"""make bench (REL-BENCH-002): idle CPU and RSS of muzzle's long-running processes.

Usage: python3 idle.py <muzzle> <work dir>. Uses the XDG dirs already in the environment (run.sh's
private ones). Prints one JSON object: CPU as a percentage of one CPU averaged over 10 s, RSS in MB,
for an idle non-interactive session, a detached supervisor with a full history (DASH-ATT-018), the
dash (after a session it couldn't connect to vanished, DASH-PERF-012), `muzzle attach` to an idle
session and that session's supervisor while attached (DASH-PERF-013).
"""

import json
import os
import pty
import re
import select
import signal
import subprocess
import sys
import time

WINDOW = 10.0


def cpu_seconds(pid):
    if sys.platform.startswith("linux"):
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    t = subprocess.run(["ps", "-o", "time=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    secs = 0.0
    for part in t.split(":"):
        secs = secs * 60 + float(part)
    return secs


def rss_mb(pid):
    k = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return round(int(k or 0) / 1024, 1)


def idle(pid, drain=None):
    """CPU % of one CPU over WINDOW seconds, and RSS at the end."""
    c0 = cpu_seconds(pid)
    end = time.time() + WINDOW
    while time.time() < end:
        if drain is not None:
            drain(0.2)
        else:
            time.sleep(0.2)
    return round((cpu_seconds(pid) - c0) / WINDOW * 100, 2), rss_mb(pid)


class Pty:
    def __init__(self, argv, cols=120, rows=40):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ["TERM"] = "xterm-256color"
            os.execv(argv[0], argv)
        import fcntl
        import struct
        import termios

        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.out = b""

    def drain(self, wait):
        r, _, _ = select.select([self.fd], [], [], wait)
        if r:
            try:
                self.out += os.read(self.fd, 65536)
            except OSError:
                pass

    def wait_for(self, text, limit=15.0):
        end = time.time() + limit
        while time.time() < end:
            if text in self.out:
                return
            self.drain(0.1)
        raise SystemExit(f"idle.py: never saw {text!r}; got {self.out[-400:]!r}")

    def close(self):
        """SIGTERM, then SIGKILL after 3 s; returns whether SIGTERM alone ended it."""
        try:
            os.kill(self.pid, signal.SIGTERM)
            end = time.time() + 3
            while time.time() < end:
                self.drain(0.05)
                if os.waitpid(self.pid, os.WNOHANG)[0] == self.pid:
                    return True
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        except OSError:
            pass
        return False


def run_dir():
    state = os.path.join(os.environ["XDG_STATE_HOME"], "muzzle")
    try:
        with open(os.path.join(state, "run-dir")) as f:
            d = f.read().strip()
            if d:
                return d
    except OSError:
        pass
    return os.path.join(state, "run")


def supervisor_of(name):
    for _ in range(100):
        ps = subprocess.run(["ps", "-Ao", "pid=,args="], capture_output=True, text=True).stdout
        for line in ps.splitlines():
            if "--supervisor-fd" in line and f"--name {name} " in line:
                return int(line.split()[0])
        time.sleep(0.1)
    raise SystemExit(f"idle.py: no supervisor for {name}")


def step(what):
    print(f"idle.py: {what}", file=sys.stderr, flush=True)


def main():
    muzzle, work = sys.argv[1], sys.argv[2]
    os.chdir(work)
    res = {}

    step("idle session")
    s = subprocess.Popen([muzzle, "run", "--non-interactive", "--quiet", "--", "sleep", "60"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)
    res["session_cpu_pct"], res["session_rss_mb"] = idle(s.pid)
    s.terminate()
    s.wait()

    # A terminal session asks once about installing muzzle's CA on macOS: answered "no" ahead.
    state = os.path.join(os.environ["XDG_STATE_HOME"], "muzzle")
    os.makedirs(state, mode=0o700, exist_ok=True)
    open(os.path.join(state, "setup-declined-ca"), "a").close()

    # A detached session that printed 2 000 lines (a full history), then idles.
    script = "i=0; while [ $i -lt 2000 ]; do printf 'bench history line %04d with some text\\n' $i; i=$((i+1)); done; exec sleep 600"
    step("detached session")
    d = Pty([muzzle, "run", "--detach", "--name", "benchidle", "--", "/bin/sh", "-c", script])
    d.wait_for(b"muzzle attach benchidle", 30)
    d.close()
    sup = supervisor_of("benchidle")
    time.sleep(3)
    res["detached_cpu_pct"], res["detached_rss_mb"] = idle(sup)

    # The dash, after a listed session it couldn't connect to vanished.
    step("dash")
    dash = Pty([muzzle, "dash"], 160, 40)
    dash.wait_for(b"benchidle")
    fake = os.path.join(run_dir(), "0123456789abcdef0123456789abcdef.sock")
    open(fake, "w").close()
    t = time.time() + 5
    while time.time() < t:
        dash.drain(0.2)
    os.remove(fake)
    t = time.time() + 3
    while time.time() < t:
        dash.drain(0.2)
    res["dash_cpu_pct"], res["dash_rss_mb"] = idle(dash.pid, dash.drain)
    if not dash.close():
        step("the dash didn't end on SIGTERM")

    # `muzzle attach` to the idle session, and the supervisor while attached.
    step("attach")
    a = Pty([muzzle, "attach", "benchidle"])
    a.wait_for(b"detach")
    t = time.time() + 2
    while time.time() < t:
        a.drain(0.2)
    c0 = cpu_seconds(sup)
    res["attach_cpu_pct"], res["attach_rss_mb"] = idle(a.pid, a.drain)
    res["attached_supervisor_cpu_pct"] = round((cpu_seconds(sup) - c0) / WINDOW * 100, 2)
    a.close()
    os.kill(sup, signal.SIGTERM)
    print(json.dumps(res))


main()
