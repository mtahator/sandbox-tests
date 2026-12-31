"""No place at all: the program as any other of this person. Only to show that an attempt is real.
The runner starts this on throw-away machines only."""

import os
import subprocess
import sys


class Run:
    def __init__(self, spec):
        self.spec = spec
        log = open(spec.log, "wb") if spec.log else None
        more = {"close_fds": False} if sys.platform == "win32" else {"pass_fds": spec.left_open}
        self.child = subprocess.Popen(
            list(map(str, spec.args)), cwd=os.path.join(spec.folder, "out"),
            env={**os.environ, **{name: str(value) for name, value in spec.env.items()}},
            stdin=subprocess.DEVNULL if log else subprocess.PIPE, stdout=log or subprocess.PIPE,
            stderr=subprocess.STDOUT, **more)
        if log:
            log.close()
        self.stdin, self.stdout, self.pid = self.child.stdin, self.child.stdout, self.child.pid
        self.sid_text = ""
        if spec.before_start:
            spec.before_start(self)

    def wait(self, seconds):
        try:
            return self.child.wait(seconds)
        except subprocess.TimeoutExpired:
            return None

    def messages(self):
        return []

    def stop(self):
        self.child.kill()

    def close(self):
        if self.child.poll() is None:
            self.child.kill()
            self.child.wait(10)
        for stream in (self.stdin, self.stdout):
            if stream:
                try:
                    stream.close()
                except OSError:
                    pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
