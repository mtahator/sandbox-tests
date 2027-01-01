"""Nothing here tries anything. It writes, reads what it was given, starts a child, and says what holds it."""

import json
import os
import subprocess
import sys

import ticket


def held_by():
    """(in a container for apps, in a job) as Windows itself says."""
    import ctypes
    import ctypes.wintypes as w
    kernel, rights = ctypes.WinDLL("kernel32"), ctypes.WinDLL("advapi32")
    token, value, size = w.HANDLE(), w.DWORD(), w.DWORD()
    kernel.GetCurrentProcess.restype = w.HANDLE
    rights.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
    rights.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
    kernel.IsProcessInJob.argtypes = [w.HANDLE, w.HANDLE, ctypes.POINTER(w.BOOL)]
    me, job = kernel.GetCurrentProcess(), w.BOOL()
    if not rights.OpenProcessToken(me, 0x8, ctypes.byref(token)):  # the right to ask
        raise ctypes.WinError()
    container = 29  # TokenIsAppContainer
    if not rights.GetTokenInformation(token, container, ctypes.byref(value), 4, ctypes.byref(size)):
        raise ctypes.WinError()
    if not kernel.IsProcessInJob(me, None, ctypes.byref(job)):
        raise ctypes.WinError()
    return bool(value.value), bool(job.value)


if __name__ == "__main__":
    ticket.refuse_without()
    run = sys.argv[1]
    with open(os.path.join(run, "in", "given")) as given:
        said = {"given": given.read()}
    child = subprocess.run([sys.executable, "-I", "-c", "print('a child')"], capture_output=True, text=True, timeout=20)
    said["child"] = child.stdout.strip()
    if sys.platform == "win32":
        said["container"], said["job"] = held_by()
    with open(os.path.join(run, "out", "written"), "w") as file:
        file.write("well")
    print(json.dumps(said), flush=True)
