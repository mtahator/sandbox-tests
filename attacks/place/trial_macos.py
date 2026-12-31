"""The second place of the tests on macOS: the rules that ship, by `sandbox-exec`, with one of them widened or
left off. Test code, not what ships: only planted faults run in it. It holds no limits and ends only the first
process."""

import os
import subprocess
from pathlib import Path

RULES = Path(__file__).resolve().parents[2] / "src" / "system" / "macos.sb"
WIDER = {"network_off": "(allow network*)\n(allow system-socket)",
         "services_shut": "(allow mach-lookup)",
         "processes_shut": "(allow process-info*)\n(allow sysctl-read)\n(allow signal)"}


class Run:
    """The same face as `trial_linux.Run`."""

    def __init__(self, spec):
        self.spec, without = spec, spec.without
        tmp = os.path.join(spec.folder, "tmp")
        own = {"PATH": "/usr/bin:/bin", "HOME": tmp, "TMPDIR": tmp, "TEMP": tmp, "LANG": "en_US.UTF-8",
               "PYTHONPATH": spec.environment, "PYTHONDONTWRITEBYTECODE": "1"}
        env = {**(os.environ if "clean_variables" in without else {}), **own, **spec.env}
        line = list(map(str, spec.args))
        if "rules" not in without:
            line = ["/usr/bin/sandbox-exec", *self.rules(), *line]
        log = open(spec.log, "wb") if spec.log else None
        self.child = subprocess.Popen(line, cwd=os.path.join(spec.folder, "out"), env={k: str(v) for k, v in env.items()},
                                      stdin=subprocess.DEVNULL if log else subprocess.PIPE,
                                      stdout=log or subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                                      pass_fds=spec.left_open if "own_handles" in without else ())
        if log:
            log.close()
        self.stdin, self.stdout, self.pid = self.child.stdin, self.child.stdout, self.child.pid

    def rules(self):
        spec, without = self.spec, self.spec.without
        text, given = RULES.read_text(), ["-D", "MARK=ql-attack.none"]
        runs, given_write = "file-map-executable process-exec*", "file-write* file-link"

        def folder(path, what):
            nonlocal text
            name = f"P{len(given) // 2}"
            given.extend(["-D", f"{name}={os.path.realpath(path)}"])
            text += (f'\n(allow file-read-metadata (path-ancestors (param "{name}")))'
                     f'\n(allow file-read* {what} (subpath (param "{name}")))')
        shut = runs + (" " + given_write if "read_only" in without else "")
        for name in ("code", "in"):
            folder(os.path.join(spec.folder, name), shut)
        for name in ("out", "tmp"):
            folder(os.path.join(spec.folder, name), "file-write*")
        for path in (spec.environment, *spec.libraries):
            folder(path, shut if path == spec.environment else runs)
        for path in spec.extra_read:
            folder(path, runs)
        text += "".join("\n" + WIDER[name] for name in without if name in WIDER)
        return [*given, "-p", text]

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
