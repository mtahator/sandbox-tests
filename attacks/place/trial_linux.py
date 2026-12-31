"""The second place of the tests on Linux: the system's Bubblewrap in a scope of the user, with a call filter.

Protections can be taken out one by one, four of them only here (`process_space`, `clean_variables`,
`own_handles`, `read_only`). Test code, not what ships: only planted faults run in it.
"""

import re
import shutil
import socket
import struct
import subprocess
import time
import uuid
from pathlib import Path

# Refused system calls, x86-64. Made by hand from a list of kinds, not from what real packages call.
REFUSED = {
    "ptrace": 101, "pivot_root": 155, "chroot": 161, "mount": 165, "umount2": 166,
    "swapon": 167, "swapoff": 168, "reboot": 169, "init_module": 175, "delete_module": 176,
    "kexec_load": 246, "add_key": 248, "request_key": 249, "keyctl": 250, "unshare": 272,
    "perf_event_open": 298, "open_by_handle_at": 304, "setns": 308, "process_vm_readv": 310,
    "process_vm_writev": 311, "finit_module": 313, "kexec_file_load": 320, "bpf": 321,
    "userfaultfd": 323, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
    "open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432,
    "fspick": 433, "mount_setattr": 442,
}
SOCKET, CLONE, CLONE3 = 41, 56, 435
ALLOWED_FAMILIES = (socket.AF_UNIX, socket.AF_INET, socket.AF_INET6, socket.AF_NETLINK)


def filter_program():
    """Classic BPF: a wrong architecture ends the program, a refused call gives an error, all else passes."""
    def step(code, yes, no, value):
        return struct.pack("HBBI", code, yes, no, value)
    load, equal, any_bit, at_least, answer = 0x20, 0x15, 0x45, 0x35, 0x06
    allow, refuse, missing, kill = 0x7FFF0000, 0x00050001, 0x00050026, 0x80000000
    code = [step(load, 0, 0, 4), step(equal, 1, 0, 0xC000003E), step(answer, 0, 0, kill),
            step(load, 0, 0, 0), step(at_least, 0, 1, 0x40000000), step(answer, 0, 0, refuse)]
    for number in REFUSED.values():
        code += [step(equal, 0, 1, number), step(answer, 0, 0, refuse)]
    # clone3 hides its flags behind a pointer: "no such call" makes the C library use clone.
    code += [step(equal, 0, 1, CLONE3), step(answer, 0, 0, missing)]
    code += [step(equal, 0, 4, CLONE), step(load, 0, 0, 16),
             step(any_bit, 0, 1, 0x7E020000), step(answer, 0, 0, refuse), step(answer, 0, 0, allow)]
    code += [step(equal, 0, 2 + len(ALLOWED_FAMILIES), SOCKET), step(load, 0, 0, 16)]
    for index, family in enumerate(ALLOWED_FAMILIES):
        code.append(step(equal, len(ALLOWED_FAMILIES) - index, 0, int(family)))
    code += [step(answer, 0, 0, refuse), step(answer, 0, 0, allow)]
    return b"".join(code)


def keeps_scope():
    """systemd 253 and later know the setting for scopes."""
    text = subprocess.run(["systemctl", "--version"], capture_output=True, text=True).stdout
    return int(text.split()[1]) >= 253


BWRAP = shutil.which("bwrap", path="/usr/bin:/usr/local/bin") or "/usr/bin/bwrap"


def version():
    text = subprocess.run([BWRAP, "--version"], capture_output=True, text=True).stdout
    return tuple(map(int, re.findall(r"\d+", text)[:3]))


class Run:
    """The same face as `trial_windows.Run`."""

    def __init__(self, spec):
        self.spec, self.limits_hit, self.scope = spec, [], f"ql-attack-{uuid.uuid4().hex}.scope"
        # OOMPolicy=continue: the scope stays, so that its counters can still be read.
        line = ["systemd-run", "--user", "--scope", "--quiet", f"--unit={self.scope}",
                "-p", "MemorySwapMax=0"]
        if keeps_scope():
            line += ["-p", "OOMPolicy=continue"]
        if spec.memory:
            line += ["-p", f"MemoryMax={spec.memory}"]
        if spec.processes:
            line += ["-p", f"TasksMax={spec.processes}"]
        if spec.cpus:
            line += ["-p", f"CPUQuota={int(spec.cpus * 100)}%"]
        line += self.program()
        log = open(spec.log, "wb") if spec.log else None
        self.child = subprocess.Popen(line, stdin=subprocess.DEVNULL if log else subprocess.PIPE,
                                      stdout=log or subprocess.PIPE, stderr=subprocess.STDOUT,
                                      start_new_session=True,
                                      pass_fds=spec.left_open if "own_handles" in spec.without else ())
        if log:
            log.close()
        self.stdin, self.stdout, self.group = self.child.stdin, self.child.stdout, None
        self.seen = {"peak_memory": 0, "cpu_s": 0.0}

    def program(self):
        """The command, built from an empty root."""
        spec, without = self.spec, self.spec.without
        folder = Path(spec.folder)
        line = [BWRAP, "--unshare-user", "--unshare-ipc", "--unshare-uts",
                "--unshare-cgroup", "--new-session", "--cap-drop", "ALL"]
        if "process_space" not in without:
            line.append("--unshare-pid")
        if "clean_variables" not in without:
            line.append("--clearenv")
        if "network_off" not in without:
            line.append("--unshare-net")
        if "die_with_parent" not in without:
            line.append("--die-with-parent")
        if "no_nested" not in without and version() >= (0, 8):  # older ones do not know it
            line.append("--disable-userns")
        for name, value in {"PATH": "/usr/bin", "HOME": "/w/tmp", "TEMP": "/w/tmp",
                            "TMPDIR": "/w/tmp", "LANG": "C.UTF-8", "PYTHONPATH": "/env",
                            "PYTHONDONTWRITEBYTECODE": "1", **spec.env}.items():
            line += ["--setenv", name, value]
        line += ["--ro-bind", "/usr", "/usr", "--proc", "/proc", "--dev", "/dev"]
        for name in ("lib", "lib64", "bin", "sbin"):
            line += ["--symlink", f"usr/{name}", f"/{name}"]
        given = "--bind" if "read_only" in without else "--ro-bind"
        for name, how in (("code", given), ("in", given), ("out", "--bind"), ("tmp", "--bind")):
            line += [how, str(folder / name), f"/w/{name}"]
        if spec.environment:
            line += [given, spec.environment, "/env"]
        for name in spec.extra_read:
            line += ["--ro-bind", name, name]
        line += ["--chdir", "/w/out"]
        if "call_filter" in without:
            return [*line, "--", *spec.args]
        rules = folder / "filter"
        rules.write_bytes(filter_program())
        # The shell opens the file as number 9 and becomes Bubblewrap; its parent stays ours.
        return ["/bin/sh", "-c", 'exec 9<"$0"; exec "$@"', str(rules),
                *line, "--seccomp", "9", "--", *spec.args]

    def _counters(self):
        """Folder of the scope's counters; it is gone as soon as its last process is."""
        if not self.group:
            for _ in range(100):
                try:
                    line = Path(f"/proc/{self.child.pid}/cgroup").read_text().strip()
                except OSError:
                    break
                if line.endswith(self.scope):
                    self.group = Path("/sys/fs/cgroup" + line.split("::")[1])
                    break
                time.sleep(0.01)
        return self.group

    def _count(self, file, key=None):
        try:
            text = (self._counters() / file).read_text()
        except (OSError, TypeError):
            return 0
        if key is None:
            return int(text)
        return int(dict(line.split() for line in text.splitlines()).get(key, 0))

    def wait(self, seconds):
        until = time.monotonic() + seconds
        while True:
            self.messages()
            self.usage()
            left = until - time.monotonic()
            try:
                return self.child.wait(max(0, min(left, 0.05)))
            except subprocess.TimeoutExpired:
                if left <= 0:
                    return None

    def messages(self):
        for name, file, key in (("memory", "memory.events", "oom_kill"),
                                ("processes", "pids.events", "max")):
            if name not in self.limits_hit and self._count(file, key):
                self.limits_hit.append(name)
        return self.limits_hit

    def usage(self):
        """The last counters seen: they vanish with the last process of the scope."""
        now = {"peak_memory": self._count("memory.peak"),
               "cpu_s": self._count("cpu.stat", "usage_usec") / 1e6}
        self.seen = {name: max(value, self.seen[name]) for name, value in now.items()}
        return {**self.seen, "active": self._count("pids.current")}

    def stop(self):
        if "end_all" in self.spec.without:
            self.child.kill()  # planted fault, with `die_with_parent`: only the first process
        else:
            group = self._counters()
            try:
                (group / "cgroup.kill").write_text("1")
            except (OSError, TypeError):
                self.child.kill()

    def close(self):
        if self.child.poll() is None:
            self.stop()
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
