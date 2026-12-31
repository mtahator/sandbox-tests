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
