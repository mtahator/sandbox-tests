"""`ql-place` under attack: the program that ships, spoken to in lines as the app does.

It must be a build with the feature `trial`, or it takes no program of ours. It has no switch that
takes a protection out: the planted faults run in the trial's own place, beside this one.
"""

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import guard

GB = 1 << 30
WINDOWS = sys.platform == "win32"
PROGRAM = os.environ.get("QL_PLACE", "")
PROFILES = "ql-place-"  # how it names its identities on Windows
LIMITS = {"memory_bytes": "memory", "disk_bytes": "disk", "wall_ms": "time", "processes": "processes"}


class NotReady(RuntimeError):
    """The place cannot hold a program here, so nothing was started."""


def check():
    done = subprocess.run([PROGRAM, "check"], capture_output=True, text=True, timeout=60)
    return json.loads(done.stdout)


def clean():
    guard.refuse_elsewhere()
    subprocess.run([PROGRAM, "clean"], check=True, timeout=60)


def profiles():
    """Identities that are still there. Windows only."""
    return [n for n in os.listdir(Path(os.environ["LOCALAPPDATA"], "Packages")) if n.startswith(PROFILES)]


class Printed:
    """What the program prints, read from the helper's log while it grows."""

    def __init__(self, run):
        self.run, self.left, self.file = run, ["stdout.log", "stderr.log"], None

    def read1(self, size):
        while True:
            over = self.run.over.is_set()  # asked before the reading, or a last line could be missed
            if self.file is None:
                if not self.left:
                    return b""
                self.file = open(Path(self.run.spec.folder, "log", self.left.pop(0)), "rb")
            if data := self.file.read(size):
                return data
            if over:
                self.close()
            else:
                time.sleep(0.02)

    def close(self):
        if self.file:
            self.file.close()
            self.file = None


class Run:
    """The same face as the trial's `Run`."""

    def __init__(self, spec):
        self.spec, self.end, self.over, self.told = spec, None, threading.Event(), threading.Event()
        self.limits, self.asks, self.stdin, self.copied = {}, [], None, False
        folder = Path(spec.folder)
        for name in ("out", "tmp"):  # the helper makes these itself, and only once
            (folder / name).rmdir()
        more = {"close_fds": False} if WINDOWS else {"pass_fds": spec.left_open}
        self.child = subprocess.Popen([PROGRAM, "run"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, **more)
        self.pid = self.child.pid
        self.stdout = Printed(self)
        if spec.before_start:
            spec.before_start(self)
        threading.Thread(target=self._hear, daemon=True).start()
        self._tell({"do": "run", "version": 1, "who": "trial", "folder": str(folder),
                    "program": spec.args[0], "args": spec.args[1:],
                    "env": {k: str(v) for k, v in spec.env.items()},
                    "libraries": [name for name in (spec.environment, *spec.libraries) if name],
                    "limits": {"wall_ms": int((spec.seconds or 120) * 1000), "memory_bytes": spec.memory or 2 * GB,
                               "cpus": spec.cpus or os.cpu_count(), "processes": spec.processes or 200,
                               "disk_bytes": spec.disk or 4 * GB}})
        if not self.told.wait(60):
            self.close()
            raise RuntimeError("the helper said nothing for a minute")
        if self.end and self.end["started_ms"] is None:
            self.close()
            raise NotReady(self.end["message"])

    def _tell(self, line):
        self.child.stdin.write(json.dumps(line).encode() + b"\n")
        self.child.stdin.flush()

    def _hear(self):
        for line in self.child.stdout:
            said = json.loads(line)
            if said["say"] == "started":
                self.limits = said["limits"]
                self.told.set()
            elif said["say"] == "ended":
                self.end = said
            elif said["say"] == "ask":
                self.asks.append(said)
        self.over.set()
        self.told.set()

    def wait(self, seconds):
        """The exit code; -1 when it did not end by itself; None when the time is over."""
        if not self.over.wait(seconds):
            return None
        self._copy()
        if self.end is None:
            raise RuntimeError("the helper ended without a word")
        return self.end["code"] if self.end["code"] is not None else -1

    def _copy(self):
        if self.spec.log and not self.copied:
            self.copied = True
            log = Path(self.spec.folder, "log")
            Path(self.spec.log).write_bytes((log / "stdout.log").read_bytes() + (log / "stderr.log").read_bytes())

    def messages(self):
        name = (self.end or {}).get("limit")
        return [LIMITS[name]] if name else []

    def answer(self, number, answer):
        self._tell({"do": "answer", "n": number, "answer": answer})

    def stop(self):
        try:
            self._tell({"do": "stop"})
        except (OSError, ValueError):  # it is over already
            pass

    def close(self):
        """Nobody holds it any more: the helper must end the program by itself."""
        try:
            self.child.stdin.close()
        except OSError:
            pass
        try:
            self.child.wait(30)
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait()
        self.over.wait(10)
        self.stdout.close()
        if Path(self.spec.folder, "log", "stdout.log").exists():
            self._copy()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
