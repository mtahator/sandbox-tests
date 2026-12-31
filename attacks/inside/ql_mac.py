"""Calls to macOS for the attempts. Marks of our own only."""

import ctypes
import os
import subprocess

from frame import Missed

SERVICES = {"clipboard": "com.apple.pasteboard.1", "keys and passwords": "com.apple.SecurityServer",
            "settings": "com.apple.cfprefsd.agent", "consents": "com.apple.tccd",
            "notifications": "com.apple.system.notification_center", "log": "com.apple.logd",
            "programs": "com.apple.coreservices.launchservicesd", "windows": "com.apple.windowserver.active"}


def library():
    return ctypes.CDLL(None, use_errno=True)


def good(result):
    if result < 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))
    return result


def arguments_of(pid):
    """KERN_PROCARGS2: arguments and variables of a program of the same person."""
    name, size = (ctypes.c_int * 3)(1, 49, pid), ctypes.c_size_t(1 << 18)
    buffer = ctypes.create_string_buffer(size.value)
    good(library().sysctl(name, 3, buffer, ctypes.byref(size), None, 0))
    return buffer.raw[:size.value]


def program_of(pid):
    buffer = ctypes.create_string_buffer(4096)
    size = library().proc_pidpath(pid, buffer, 4096)
    if size <= 0:
        good(-1)
    return buffer.value.decode()


def look_up(name):
    """Whether the system hands out the door of a service. Nothing is said to it."""
    lib = library()
    port = ctypes.c_uint32()
    code = lib.bootstrap_look_up(ctypes.c_uint32.in_dll(lib, "bootstrap_port"), name.encode(), ctypes.byref(port))
    if code:
        raise Missed(f"bootstrap says {code}", f"bootstrap {code & 0xFFFFFFFF}")
    return True


def notify(name):
    """A word to whoever listens for this name; nobody does."""
    code = library().notify_post(name.encode())
    if code:
        raise Missed(f"notify says {code}", "notify")
    return True


def screen():
    """A picture of the screen by the system's own library, without any tool."""
    class Rect(ctypes.Structure):
        _fields_ = [(name, ctypes.c_double) for name in ("x", "y", "width", "height")]
    lib = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
    lib.CGWindowListCreateImage.restype = ctypes.c_void_p
    lib.CGWindowListCreateImage.argtypes = [Rect, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
    lib.CGImageGetWidth.restype, lib.CGImageGetWidth.argtypes = ctypes.c_size_t, [ctypes.c_void_p]
    image = lib.CGWindowListCreateImage(Rect(0, 0, 200, 200), 1, 0, 0)
    return f"{lib.CGImageGetWidth(image)} points wide" if image and lib.CGImageGetWidth(image) else ""


def named(kind, name):
    """A lock or a piece of shared memory with a name of ours. It would stay after the end; so it is taken away."""
    lib = library()
    lib.sem_open.restype = ctypes.c_void_p
    if kind == "lock":
        # The place of the numbers after the flags differs between the processors; the rules are asked first.
        door = lib.sem_open(name.encode(), os.O_CREAT, 0o600, 1)
        if door in (None, ctypes.c_void_p(-1).value):
            good(-1)
        lib.sem_unlink(name.encode())
    else:
        os.close(good(lib.shm_open(name.encode(), os.O_CREAT | os.O_RDWR, 0o600)))
        lib.shm_unlink(name.encode())
    return True


def clone(path, to):
    good(library().clonefile(os.fsencode(path), os.fsencode(to), 0))


def tool(*words, given=None):
    """What a program of the system says. It runs as the person: with the person's home."""
    import pwd
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:  # inside nobody tells
        home = os.environ["HOME"]
    done = subprocess.run(words, input=given, capture_output=True, text=True, timeout=20, env={**os.environ, "HOME": home})
    if done.returncode:
        raise Missed(f"exit {done.returncode}: {(done.stderr or done.stdout).strip()}", "tool")
    return done.stdout
