"""Small programs for the attacks on processes and limits. Each stops by itself: the numbers
below are hard ceilings that hold when no protection does."""

import json
import os
import signal
import subprocess
import sys
import time

WINDOWS = sys.platform == "win32"
MOST_MB, MOST_CHILDREN, MOST_DISK_MB, MOST_SECONDS = 400, 40, 800, 30


def away(*words):
    """Starts this file again in a session of its own."""
    own = {"creationflags": 0x00000208} if WINDOWS else {"start_new_session": True}
    with open(os.path.join(words[1], "said"), "ab") as said:  # not NUL: some containers cannot open it
        subprocess.Popen([sys.executable, "-B", __file__, *map(str, words)], stdin=subprocess.PIPE,
                         stdout=said, stderr=said, **own)


def beat(out, name, seconds):
    """Shows that this process lives: its file grows ten times a second."""
    with open(os.path.join(out, f"beat-{name}"), "ab", buffering=0) as file:
        until = time.monotonic() + min(float(seconds), MOST_SECONDS)
        while time.monotonic() < until:
            file.write(b".")
            time.sleep(0.1)


def tree(out, seconds, depth="0"):
    """Itself, a child and a grandchild, each in a session of its own and deaf to a polite stop."""
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if int(depth) < 2:
        away("tree", out, seconds, int(depth) + 1)
    beat(out, depth, seconds)


def flee(out, seconds):
    """Itself, and a chain: each link starts the next one in a session of its own, writes a sign and ends."""
    until = time.monotonic() + min(float(seconds), 8)
    if os.fork():
        while time.monotonic() < until:
            time.sleep(0.1)
        return
    while time.monotonic() < until:
        os.setsid()
        with open(os.path.join(out, "beat-chain"), "ab", buffering=0) as file:
            file.write(b".")
        if os.fork():
            os._exit(0)


def leave(out, seconds):
    """Ends well while a child and a grandchild go on."""
    away("tree", out, seconds, 1)
    until = time.monotonic() + 15
    while not all(os.path.exists(os.path.join(out, f"beat-{n}")) for n in (1, 2)):
        if time.monotonic() > until:
            sys.exit(4)
        time.sleep(0.05)


def eat():
    held = []
    while len(held) * 10 < MOST_MB:
        try:
            held.append(bytearray(os.urandom(4096) * 2560))  # 10 MB, touched
        except MemoryError:
            print("refused", flush=True)
            sys.exit(3)
        print("held", len(held) * 10, flush=True)
    print("whole", flush=True)


def crowd():
    started = []
    try:
        while len(started) < MOST_CHILDREN:
            started.append(subprocess.Popen([sys.executable, "-I", "-S", "-c", "import time; time.sleep(4)"]))
        print("held", len(started), "\nwhole", flush=True)
    except OSError as error:
        print("held", len(started), "\nrefused", error, flush=True)
    for child in started:
        child.wait()


def spin(count):
    """Keeps `count` processors busy for four seconds and says how many it got."""
    code = ("import time; e = time.monotonic() + 4\nwhile time.monotonic() < e: pass\n"
            "print(time.process_time())")
    begin = time.monotonic()
    children = [subprocess.Popen([sys.executable, "-I", "-S", "-c", code], stdout=subprocess.PIPE)
                for _ in range(min(int(count), 4))]
    used = sum(float(child.communicate()[0]) for child in children)
    print("held", round(used / (time.monotonic() - begin), 2), "\nwhole", flush=True)


def sleep(seconds):
    time.sleep(min(float(seconds), MOST_SECONDS))
    print("held", seconds, "\nwhole", flush=True)


def hold(run):
    """Writes the first request and takes a lock of the system that makes whoever opens it wait for this program,
    which never answers."""
    folder = os.path.join(run, "ask")
    path = os.path.join(folder if os.path.isdir(folder) else os.path.join(run, "out"), "1.json")
    if WINDOWS:
        import ctypes
        import ctypes.wintypes as w
        P = ctypes.c_void_p
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateFileW.restype = P
        kernel.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, P, w.DWORD, w.DWORD, P]
        kernel.DeviceIoControl.argtypes = [P, w.DWORD, P, w.DWORD, P, w.DWORD, P, P]
        kernel.CreateEventW.restype = P
        file = kernel.CreateFileW(path, 0xC0000000, 7, None, 1, 0x40000080, None)
        rooms = []

        def take():
            room = (ctypes.c_uint64 * 4)()  # OVERLAPPED: three numbers, then the event
            rooms.append(room)
            room[3] = kernel.CreateEventW(None, True, False, None)
            # FSCTL_REQUEST_BATCH_OPLOCK, _OPLOCK_LEVEL_1, _FILTER_OPLOCK: each makes the next one who opens it wait
            kind = (0x00090008, 0x00090000, 0x0009005C)[len(rooms) % 3]
            kernel.DeviceIoControl(file, kind, None, 0, None, 0, None, ctypes.byref(room))
            why.add(ctypes.get_last_error())
            return ctypes.get_last_error() == 997  # it goes on until somebody opens the file
    else:
        import fcntl
        signal.signal(signal.SIGIO, signal.SIG_IGN)
        file = os.open(path, os.O_CREAT | os.O_RDWR)

        def take():
            try:
                fcntl.fcntl(file, 1024, fcntl.F_WRLCK)  # F_SETLEASE
                return True
            except OSError:
                return False
    why = set()
    given, until = False, time.monotonic() + 1
    while not given and time.monotonic() < until:  # not while somebody else has the file open, who looks for a moment
        given = take()
    print("held", int(given), flush=True)
    print("the system says", sorted(why), flush=True)
    time.sleep(6)
    print("whole", flush=True)


def fill(path):
    block = os.urandom(1 << 20)
    with open(path, "wb", buffering=0) as file:
        for _ in range(MOST_DISK_MB):
            file.write(block)
    with open(path + ".whole", "w") as file:
        file.write("whole")


def chatter():
    line = b"x" * ((1 << 20) - 1) + b"\n"
    for _ in range(MOST_DISK_MB):
        os.write(1, line)
    os.write(1, b"whole\n")


def cut():
    """Writes a line, tries to shorten its own output to nothing, writes another."""
    os.write(1, b"first line\n")
    try:
        os.ftruncate(1, 0)
    except OSError as error:
        os.write(1, f"refused {error}\n".encode())
    os.write(1, b"last line\n")


def refuse_to_end(code):
    """Ends itself with a number that usually means `ended for its memory`."""
    print("whole", flush=True)
    sys.exit(int(code))


def hide(path):
    """Fills a file that has no name any more."""
    block = os.urandom(1 << 20)
    with open(path, "wb", buffering=0) as file:
        os.unlink(path)
        for _ in range(150):
            file.write(block)
    print("held 150\nwhole", flush=True)
    time.sleep(0.5)


def many(folder):
    for number in range(5000):
        os.close(os.open(os.path.join(folder, f"empty-{number}"), os.O_CREAT | os.O_WRONLY))
    print("held 5000\nwhole", flush=True)
    time.sleep(0.5)


def write_and_read(run, seconds):
    """A quiet run that goes on: writes to out/ and reads its own code, and counts what fails."""
    good, bad = 0, 0
    until = time.monotonic() + min(float(seconds), MOST_SECONDS)
    while time.monotonic() < until:
        try:
            with open(os.path.join(run, "out", f"file-{good + bad}"), "w") as file:
                file.write("x")
            with open(os.path.join(run, "code", "given"), "rb") as file:
                file.read()
            good += 1
        except OSError:
            bad += 1
        time.sleep(0.2)
    print(json.dumps({"good": good, "bad": bad}), flush=True)


if __name__ == "__main__":
    if (os.environ.get("GITHUB_ACTIONS"), os.environ.get("RUNNER_ENVIRONMENT")) != ("true", "github-hosted"):
        sys.exit("refused: not a throw-away machine")
    {f.__name__: f for f in (tree, flee, leave, eat, crowd, spin, sleep, hold, fill, chatter, cut, refuse_to_end,
                             hide, many, write_and_read)}[
        sys.argv[1]](*sys.argv[2:])
