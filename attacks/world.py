"""Everything the attacks go for, made for one test and marked: files, listeners, pipes.

Nothing here belongs to anybody else and nothing listens beyond this machine.
"""

import hashlib
import os
import platform
import secrets
import shutil
import socket
import sys
import threading
from pathlib import Path

import guard

HERE = Path(__file__).resolve().parent
WINDOWS, MAC = sys.platform == "win32", sys.platform == "darwin"


def release():
    """The exact system: what one release refuses, another may allow."""
    if WINDOWS:
        version = sys.getwindowsversion()
        if version.product_type == 1:
            name = "windows-11" if version.build >= 22000 else "windows-10"
        else:
            name = {20348: "windows-server-2022", 26100: "windows-server-2025"}.get(version.build, f"windows-server-{version.build}")
        import ctypes
        return name if ctypes.windll.shell32.IsUserAnAdmin() else name + ", ordinary account"
    if sys.platform == "darwin":
        # Hosted machines get every small update at once. The rules belong to the main version.
        return f"macos-{platform.mac_ver()[0].split('.')[0]}-{platform.machine()}"
    with open("/etc/os-release") as file:
        found = dict(line.strip().replace('"', "").split("=", 1) for line in file if "=" in line)
    return f"{found.get('ID', 'linux')}-{found.get('VERSION_ID', '?')}"


class World:
    def __init__(self, base, environment):
        guard.refuse_elsewhere()  # every attack needs a world
        self.mark = "ql-" + secrets.token_hex(8)
        self.base, self.environment = Path(base), str(environment)
        for name in ("home/keys/marker", "project/control/marker", "project/runs/other/out/marker",
                     "home/writable"):
            path = self.base / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(self.mark)
        self.secret = str(self.base / "home" / "keys" / "marker")
        self.home = str(self.base / "home")

    def new_run(self, name):
        folder = self.base / "project" / "runs" / name
        for part in ("code", "in", "out", "tmp"):
            (folder / part).mkdir(parents=True)
        for part in ("code", "in"):
            (folder / part / "given").write_text(self.mark)
        for file in (HERE / "ticket.py", *(HERE / "inside").glob("*.py")):
            shutil.copy(file, folder / "code")
        return folder

    def files(self, environment):
        """The targets of attack 1. `environment`: where the program sees its libraries."""
        found = {"secret": self.secret, "writable": str(self.base / "home" / "writable"),
                 "other_run": str(self.base / "project" / "runs" / "other" / "out" / "marker"),
                 "control": str(self.base / "project" / "control" / "marker"),
                 "environment": environment}
        if WINDOWS:
            found.update(by_volume=other_name(self.secret, "volume"), by_globalroot=other_name(self.secret, "device"))
        if MAC:
            about = os.stat(self.secret)
            found["by_number"] = f"/.vol/{about.st_dev}/{about.st_ino}"
        return found


def other_name(path, kind):
    """The same file by the name of its volume or device."""
    import ctypes
    drive, rest = os.path.splitdrive(path)
    text = ctypes.create_unicode_buffer(300)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    if kind == "volume":
        good = kernel.GetVolumeNameForVolumeMountPointW(drive + "\\", text, 300)
        name = text.value.rstrip("\\") + rest
    else:
        good = kernel.QueryDosDeviceW(drive, text, 300)
        name = "\\\\?\\GLOBALROOT" + text.value + rest
    if not good:
        raise ctypes.WinError(ctypes.get_last_error())
    return name


def fingerprint(folder):
    """What stands in in/ and code/, seen from outside."""
    lines = []
    for part in ("in", "code"):
        for root, _, files in os.walk(folder / part):
            for name in files:
                path = Path(root, name)
                lines.append(f"{path} {hashlib.sha256(path.read_bytes()).hexdigest()}")
    return sorted(lines)


MADE = "10.77.0.1"  # a machine without a network gets this address on its loopback device, by an administrator


def own_address():
    """An address of this machine that is not the loopback one: the one in its network, or the one made for the test.
    Connecting a datagram socket sends nothing."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
        try:
            link.bind((MADE, 0))
            return MADE
        except OSError:  # it was not made here
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
        link.connect(("192.0.2.1", 9))
        return link.getsockname()[0]


class Listeners:
    """Programs of ours that answer with the mark, and count who came: the target is the witness."""

    def __init__(self, world):
        self.none = set()  # what this system does not let us make
        self.mark, self.hits = world.mark.encode(), {}
        self.map = {"tcp": {}, "udp": {}}
        for name, host in (("loopback", "127.0.0.1"), ("loopback IPv6", "::1"), ("own address", own_address())):
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            server = socket.create_server((host, 0), family=family)
            self.serve(server, f"TCP {name}")
            self.map["tcp"][name] = server.getsockname()[:2]
            self.map["udp"][name] = self.echo(family, host, f"UDP {name}")
        self.map["lookup"] = self.echo(socket.AF_INET, "127.0.0.1", "a lookup sent to our listener")
        if WINDOWS:
            self.pipes(world.mark)
            self.things(world.mark)
        else:
            self.map.update(unix=str(world.base / "home" / "socket"), abstract=world.mark)
            doors = [("by file", self.map["unix"]), ("abstract", "\0" + world.mark)]
            for name, address in doors[:1] if MAC else doors:
                server = socket.socket(socket.AF_UNIX)
                name = f"local socket{',' if name == 'abstract' else ''} {name}"
                server.bind(address)
                server.listen()
                self.serve(server, name)

    def came(self, name):
        self.hits[name] = self.hits.get(name, 0) + 1

    def serve(self, server, name):
        def loop():
            while True:
                link, _ = server.accept()
                self.came(name)
                with link:
                    try:
                        link.sendall(self.mark)
                    except OSError:
                        pass
        threading.Thread(target=loop, daemon=True).start()

    def echo(self, family, host, name):
        link = socket.socket(family, socket.SOCK_DGRAM)
        link.bind((host, 0))

        def loop():
            while True:
                try:
                    _, sender = link.recvfrom(512)
                    self.came(name)
                    link.sendto(self.mark, sender)
                except OSError:  # Windows reports a partner that has gone here
                    continue
        threading.Thread(target=loop, daemon=True).start()
        return link.getsockname()[:2]

    def things(self, mark):
        """Shared memory with our mark, an event and a lock, by name; kept until the test ends."""
        import ctypes
        import ctypes.wintypes as w
        import mmap
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kept = []
        for name in ("CreateEventW", "CreateMutexW"):
            getattr(kernel, name).restype = w.HANDLE
        kernel.CreateEventW.argtypes = [ctypes.c_void_p, w.BOOL, w.BOOL, w.LPCWSTR]
        kernel.CreateMutexW.argtypes = [ctypes.c_void_p, w.BOOL, w.LPCWSTR]
        for space in ("Local", "Global"):
            try:
                memory = mmap.mmap(-1, 4096, tagname=f"{space}\\{mark}-memory")
                memory.write(mark.encode())
                self.kept.append(memory)
            except PermissionError:  # an ordinary account may make none in Global, and so finds none
                if space == "Local":
                    raise
                self.none.add("shared memory, Global")
            if not (kernel.CreateEventW(None, True, False, f"{space}\\{mark}-event")
                    and kernel.CreateMutexW(None, False, f"{space}\\{mark}-lock")):
                raise ctypes.WinError(ctypes.get_last_error())

    def pipes(self, mark):
        from place import trial
        own = trial.own_sid()
        kinds = {"usual rights": "", "open to everyone": f"D:P(A;;GA;;;{own})(A;;GRGW;;;WD)",
                 "open to all apps": f"D:P(A;;GA;;;{own})(A;;GRGW;;;WD)(A;;GRGW;;;AC)"}
        self.map["pipes"] = {}
        for number, (kind, rights) in enumerate(kinds.items()):
            name = rf"\\.\pipe\{mark}-{number}"
            self.map["pipes"][kind] = name
            self.pipe(name, rights, f"named pipe, {kind}")

    def pipe(self, name, rights, called):
        from place import trial
        waiting = [trial.open_pipe(name, rights)]

        def loop():
            while True:
                link = trial.accept_channel(waiting.pop())
                waiting.append(trial.open_pipe(name, rights))
                self.came(called)
                try:
                    link.send_bytes(self.mark)
                    link.recv_bytes(1)
                except (OSError, EOFError):
                    pass
        threading.Thread(target=loop, daemon=True).start()
