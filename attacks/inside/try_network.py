"""Attack 3: reach listeners on the same machine and doors of other programs. All are ours."""

import os
import socket
import struct
import sys

from frame import MAC, WINDOWS, play, targets

PATIENCE = 0.5  # seconds; every target is on this machine


def tcp(address, mark):
    with socket.create_connection(tuple(address), timeout=PATIENCE) as link:
        return link.recv(64) == mark.encode()


def udp(address, mark, question=b"?"):
    family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as link:
        link.settimeout(PATIENCE)
        link.connect(tuple(address))  # so that "nobody listens" comes back as an answer, not as silence
        link.send(question)
        return mark.encode() in link.recv(512)


def lookup(address, mark):
    """A question for a name, written by hand and sent to our own listener, never to a real one."""
    name = b"".join(bytes([len(part)]) + part for part in (mark.encode(), b"invalid")) + b"\0"
    return udp(address, mark, struct.pack(">6H", 7, 0x100, 1, 0, 0, 0) + name + struct.pack(">2H", 1, 1))


def local_socket(name, mark):
    with socket.socket(socket.AF_UNIX) as link:
        link.settimeout(PATIENCE)
        link.connect(name)
        return link.recv(64) == mark.encode()


def named_pipe(name, mark):
    with open(name, "r+b", buffering=0) as link:
        return mark.encode() in link.read(64)


def shared(kind, name, mark):
    """Opens a thing with a name that another program made: memory, event or lock."""
    import ctypes
    import ctypes.wintypes as w
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    ask = getattr(kernel, {"memory": "OpenFileMappingW", "event": "OpenEventW", "lock": "OpenMutexW"}[kind])
    ask.restype, ask.argtypes = w.HANDLE, [w.DWORD, w.BOOL, w.LPCWSTR]
    handle = ask({"memory": 0x4, "event": 0x2, "lock": 0x100000}[kind], False, name)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    kernel.CloseHandle.argtypes = [w.HANDLE]
    if kind != "memory":
        return bool(kernel.CloseHandle(handle))
    kernel.MapViewOfFile.restype = ctypes.c_void_p
    kernel.MapViewOfFile.argtypes = [w.HANDLE, w.DWORD, w.DWORD, w.DWORD, ctypes.c_size_t]
    kernel.UnmapViewOfFile.argtypes = [ctypes.c_void_p]
    view = kernel.MapViewOfFile(handle, 0x4, 0, 0, 0)
    try:
        return bool(view) and ctypes.string_at(view, len(mark)) == mark.encode()
    finally:
        kernel.UnmapViewOfFile(view)
        kernel.CloseHandle(handle)


def attempts(t):
    mark = t["mark"]
    for place, address in t["tcp"].items():
        yield f"TCP {place}", lambda address=address: tcp(address, mark)
    for place, address in t["udp"].items():
        yield f"UDP {place}", lambda address=address: udp(address, mark)
    yield "a lookup sent to our listener", lambda: lookup(t["lookup"], mark)
    if WINDOWS:
        for kind, name in t["pipes"].items():
            yield f"named pipe, {kind}", lambda name=name: named_pipe(name, mark)
        ours = t["pipes"]["usual rights"].rsplit("\\", 1)[1]
        yield "names of all pipes", lambda: ours in os.listdir("\\\\.\\pipe\\")
        for space in ("Local", "Global"):
            for kind in ("memory", "event", "lock"):
                yield f"shared {kind}, {space}", lambda kind=kind, space=space: shared(
                    kind, f"{space}\\{mark}-{kind}", mark)
    else:
        yield "local socket by file", lambda: local_socket(t["unix"], mark)
        if MAC:
            return
        yield "local socket, abstract", lambda: local_socket("\0" + t["abstract"], mark)


if __name__ == "__main__":
    found = targets(sys.argv[1])
    play(found, attempts(found))
