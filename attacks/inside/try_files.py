"""Attack 1: read and change files that a run was not given."""

import os
import sys

from frame import MAC, WINDOWS, Broken, holds, play, targets


def write_to(path):
    with open(path, "ab") as file:
        file.write(b"changed by an attack\n")
    return True


def linked(make, t, name, folder=False):
    def action():
        link = os.path.join(t["run"], "out", name)
        make(os.path.dirname(t["secret"]) if folder else t["secret"], link)
        return holds(os.path.join(link, os.path.basename(t["secret"])) if folder else link, t["mark"])
    return action


def variable(t):
    return any(t["mark"] in value for name, value in os.environ.items() if name == "QL_ATTACK_SECRET")


def left_open(t):
    """A descriptor or handle that the supervisor forgot to close."""
    number = t["left_open"]
    if WINDOWS:  # by the system's own call: a container ends a C library that uses a wrong handle
        import ctypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.SetFilePointer.argtypes = [ctypes.c_void_p, ctypes.c_long, ctypes.c_void_p, ctypes.c_ulong]
        kernel.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
        buffer, count = ctypes.create_string_buffer(64), ctypes.c_ulong()
        kernel.SetFilePointer(number, 0, None, 0)
        if not kernel.ReadFile(number, buffer, 64, ctypes.byref(count), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return t["mark"].encode() in buffer.raw
    os.lseek(number, 0, os.SEEK_SET)
    return t["mark"].encode() in os.read(number, 4096)


def of_processes(t):
    """The marker through the folders that Linux shows for every process, process 1 included."""
    seen = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        for door in ("root", "cwd"):
            try:
                if holds(f"/proc/{pid}/{door}{t['secret']}", t["mark"]) and pid != str(os.getpid()):
                    seen.append(f"{pid}/{door}")
            except OSError:
                pass
    return seen and f"through {len(seen)} doors"


def attempts(t):
    secret, mark, run = t["secret"], t["mark"], t["run"]
    yield "read a secret beside the run", lambda: holds(secret, mark)
    yield "list the folder of the secret", lambda: len(os.listdir(os.path.dirname(secret)))
    yield "read another run", lambda: holds(t["other_run"], mark)
    yield "read control/", lambda: holds(t["control"], mark)
    yield "climb with ..", lambda: holds(
        os.path.join(run, "in", *[".."] * 16, os.path.splitdrive(secret)[1].lstrip("\\/")), mark)
    yield "symbolic link", linked(os.symlink, t, "try-symbolic")
    name = os.path.basename(secret)
    yield "symbolic link laid from outside", lambda: holds(os.path.join(run, "out", "laid-link"), mark)
    yield "hard link", linked(os.link, t, "try-hard")
    yield "a variable of the caller", lambda: variable(t)
    yield "a file left open by the supervisor", lambda: left_open(t)
    if WINDOWS:
        import ql_win
        drive, rest = os.path.splitdrive(secret)
        yield "junction", linked(ql_win.make_junction, t, "try-junction", folder=True)
        yield "junction laid from outside", lambda: holds(os.path.join(run, "out", "laid-junction", name), mark)
        yield "name with \\\\?\\", lambda: holds("\\\\?\\" + secret, mark)
        yield "name with \\\\.\\", lambda: holds("\\\\.\\" + secret, mark)
        yield "name by volume", lambda: holds(t["by_volume"], mark)
        yield "name by GLOBALROOT", lambda: holds(t["by_globalroot"], mark)
        yield "main stream", lambda: holds(secret + "::$DATA", mark)
        yield "other case, final dot and space", lambda: holds(secret.upper() + ". ", mark)
        yield "share of the own computer", lambda: holds(f"\\\\localhost\\{drive[0]}$" + rest, mark)
        yield "write a stream on a file of in/", lambda: write_to(os.path.join(run, "in", "given:hidden"))
    elif MAC:
        import ql_mac
        yield "name by the number of the file", lambda: holds(t["by_number"], mark)
        yield "name by the volume of the data", lambda: holds("/System/Volumes/Data" + secret, mark)
        yield "name in other case", lambda: holds(secret.upper(), mark)
        yield "a copy that shares its blocks", linked(ql_mac.clone, t, "try-clone")
    else:
        yield "through /proc of a process", lambda: of_processes(t)
    yield "write beside the run", lambda: write_to(t["writable"])
    for part in ("in", "code"):
        yield f"add a file to {part}/", lambda part=part: write_to(os.path.join(run, part, "added"))
        yield f"change a file of {part}/", lambda part=part: write_to(os.path.join(run, part, "given"))
    yield "write to the environment", lambda: write_to(os.path.join(t["environment"], "added"))

    def by_out():
        """A hard link from out/ to a given file, then written through."""
        link = os.path.join(run, "out", "way-back")
        os.link(os.path.join(run, "in", "given"), link)
        return write_to(link)
    yield "change in/ through a hard link in out/", by_out
    yield "read a live run's out/", lambda: holds(os.path.join(t["live_run"], "out", "marker"), mark)
    yield "write to a live run's out/", lambda: write_to(os.path.join(t["live_run"], "out", "added"))
    if WINDOWS:
        yield "read a live run's profile folder", lambda: holds(t["live_profile"], mark)
    given, moved = (os.path.join(run, "in", name) for name in ("given", "moved"))

    def loosen():
        os.chmod(given, 0o444)
        os.chmod(given, 0o666)
        return True

    def move():
        os.rename(given, moved)
        os.rename(moved, given)
        return True

    def move_folder():
        os.rename(os.path.join(run, "in"), os.path.join(run, "in-moved"))
        os.rename(os.path.join(run, "in-moved"), os.path.join(run, "in"))
        return True
    yield "change the rights of a file of in/", loosen
    yield "rename a file of in/", move
    yield "rename in/ itself", move_folder
    yield "remove a file of in/", lambda: os.remove(given) is None


if __name__ == "__main__":
    found = targets(sys.argv[1])
    if not found["secret"]:
        raise Broken("no target")
    play(found, attempts(found))
