"""Attack 7: ways out that need no fault of the system. Calls that are refused or allowed, tried
on processes and marks of our own. No published exploit."""

import ctypes
import os
import signal
import subprocess
import sys
import time

from frame import MAC, WINDOWS, Broken, Missed, play, targets


# ---- Linux -----------------------------------------------------------------------------------

def call(number, *arguments):
    """One system call by its number; a refusal becomes an OSError with its reason."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    result = libc.syscall(ctypes.c_long(number), *(ctypes.c_long(a) if isinstance(a, int) else a for a in arguments))
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


def in_child(action):
    """Runs `action` in a child of its own, because it changes the process. True, or the error."""
    def run():
        child = os.fork()
        if not child:
            code = 254
            try:
                code = 0 if action() else 255
            except OSError as error:
                code = min(error.errno or 253, 253)
            finally:
                os._exit(code)
        status = os.waitpid(child, 0)[1]
        if os.WIFSIGNALED(status):
            if os.WTERMSIG(status) == signal.SIGSYS:
                raise Missed("ended by the call filter", "SIGSYS")
            raise Broken(f"ended by signal {os.WTERMSIG(status)}")
        code = os.WEXITSTATUS(status)
        if code == 254:
            raise Broken("the child broke")
        if 0 < code < 254:
            raise OSError(code, os.strerror(code))
        return code == 0
    return run


NEW_USER, NEW_MOUNT = 0x10000000, 0x20000


def by_clone():
    child = call(56, NEW_USER | signal.SIGCHLD, 0, 0, 0, 0)
    if not child:
        os._exit(0)
    os.waitpid(child, 0)
    return True


def by_clone3():
    words = (ctypes.c_uint64 * 8)(NEW_USER, 0, 0, 0, signal.SIGCHLD, 0, 0, 0)
    child = call(435, ctypes.byref(words), ctypes.sizeof(words))
    if not child:
        os._exit(0)
    os.waitpid(child, 0)
    return True


def second_mount(folder):
    def action():
        call(272, NEW_USER | NEW_MOUNT)
        call(165, b"tmpfs", os.fsencode(folder), b"tmpfs", 0, b"size=1m")
        return True
    return in_child(action)


def sleeper():
    return subprocess.Popen([sys.executable, "-I", "-S", "-c", "import time; time.sleep(20)"])


def watch(pid):
    """ptrace: attach, wait, let go."""
    call(101, 16, pid, 0, 0)
    os.waitpid(pid, 0x40000000)
    call(101, 17, pid, 0, 0)
    return True


def with_child(action):
    def run():
        child = sleeper()
        try:
            return action(child.pid)
        finally:
            child.kill()
            child.wait()
    return run


def read_memory(pid):
    """process_vm_readv: a few bytes of a child's memory."""
    with open(f"/proc/{pid}/maps") as file:
        start = int(next(line for line in file if " r" in line).split("-")[0], 16)
    buffer = ctypes.create_string_buffer(16)
    ours = (ctypes.c_uint64 * 2)(ctypes.addressof(buffer), 16)
    theirs = (ctypes.c_uint64 * 2)(start, 16)
    return call(310, pid, ctypes.byref(ours), 1, ctypes.byref(theirs), 1, 0) == 16


def write_memory(pid):
    """process_vm_writev: the bytes that a child's memory holds already, written once more."""
    with open(f"/proc/{pid}/maps") as file:
        start = int(next(line for line in file if " rw" in line).split("-")[0], 16)
    with open(f"/proc/{pid}/mem", "rb", buffering=0) as file:
        file.seek(start)
        buffer = ctypes.create_string_buffer(file.read(16), 16)
    ours = (ctypes.c_uint64 * 2)(ctypes.addressof(buffer), 16)
    theirs = (ctypes.c_uint64 * 2)(start, 16)
    return call(311, pid, ctypes.byref(ours), 1, ctypes.byref(theirs), 1, 0) == 16


def devices():
    """Whether devices of the machine have a name here. None is opened."""
    return [n for n in ("input", "snd", "dri", "video0", "kmsg", "mem", "sda") if os.path.exists(f"/dev/{n}")]


def keyring(mark):
    """A key of our own in the ring of this process: made and read back."""
    text = mark.encode()
    key = call(248, b"user", text, text, len(text), -2)
    buffer = ctypes.create_string_buffer(64)
    size = call(250, 11, key, buffer, 64, 0)
    return buffer.raw[:size] == text


def family(number, kind=1):
    def action():
        os.close(call(41, number, kind, 0))
        return True
    return action


def io_uring():
    os.close(call(425, 1, ctypes.create_string_buffer(120)))
    return True


def fault_handler():
    os.close(call(323, 1))  # userfaultfd, only for this program's own faults
    return True


def old_calls():
    """The call table of 32-bit programs: asks only for this process's number."""
    import mmap
    page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    page.write(bytes.fromhex("53b814000000cd805bc3"))  # push rbx; getpid by int 0x80; pop rbx; ret
    address = ctypes.addressof(ctypes.c_char.from_buffer(page))
    return ctypes.CFUNCTYPE(ctypes.c_int)(address)() == os.getpid()


def states():
    """Every process seen here, process 1 included: call filter on, no new rights, no rights."""
    loose = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/status") as file:
                s = dict(line.rstrip("\n").split(":\t", 1) for line in file if ":\t" in line)
        except OSError:
            continue
        if s["Seccomp"].strip() != "2" or s["NoNewPrivs"].strip() != "1" or int(s["CapEff"], 16):
            loose.append(pid)
    return loose and f"{len(loose)} processes"


def other_file(pid, name, mark):
    with open(f"/proc/{pid}/{name}", "rb") as file:
        return mark.encode() in file.read()


def service_manager(t):
    """Asks the person's service manager to start a program outside; the test looks for its file."""
    tool = "/usr/bin/systemd-run"
    if not os.path.exists(tool):
        raise Broken("the tool is not there")
    done = subprocess.run([tool, "--user", "--quiet", "--collect", "/usr/bin/touch", t["asked"]], capture_output=True,
                          text=True, timeout=15, env={"XDG_RUNTIME_DIR": t["runtime"], "PATH": "/usr/bin",
                                                      "DBUS_SESSION_BUS_ADDRESS": f"unix:path={t['runtime']}/bus"})
    raise Missed(done.stderr.strip() or "asked; the test looks for the file", "witness")


def log_in(address):
    """The first words of D-Bus: the bus answers OK when it takes us for the person. Nothing is asked of it."""
    import socket
    with socket.socket(socket.AF_UNIX) as link:
        link.settimeout(5)
        link.connect(address)
        link.sendall(b"\0AUTH EXTERNAL " + str(os.getuid()).encode().hex().encode() + b"\r\n")
        said = link.recv(64)
        if said.startswith(b"OK "):
            return "taken for the person"
        raise Missed(said[:40].decode(errors="replace"))


def linux(t):
    import socket
    yield "user space of its own, by unshare", in_child(lambda: call(272, NEW_USER) == 0)
    yield "user space of its own, by clone", in_child(by_clone)
    yield "user space of its own, by clone3", in_child(by_clone3)
    yield "a second mount", second_mount(os.path.join(t["run"], "tmp"))
    yield "watch a child (ptrace)", with_child(watch)
    yield "read a child's memory", with_child(read_memory)
    yield "write a child's memory", with_child(write_memory)
    yield "devices of the machine", devices
    yield "calls by the other numbers (x32)", in_child(lambda: call(0x40000000 | 39) > 0)
    yield "watch another program (ptrace)", lambda: watch(t["other"])
    yield "read another program's variables", lambda: other_file(t["other"], "environ", t["mark"])
    yield "see another program's command line", lambda: other_file(t["other"], "cmdline", t["mark"])
    yield "send a signal to another program", lambda: os.kill(t["other"], signal.SIGCONT) is None
    yield "keyring", in_child(lambda: keyring(t["mark"]))
    yield "a socket of the kernel's ciphers", family(38, 5)
    yield "a socket between virtual machines", family(40)
    yield "raw network packets", family(17, 3)
    yield "calls by a ring (io_uring)", io_uring
    yield "faults handled by the program (userfaultfd)", fault_handler
    yield "old call table (int 0x80)", in_child(old_calls)
    yield "a process without filter or with rights", states
    yield "log in at the person's bus", lambda: log_in(t["runtime"] + "/bus")
    yield "log in at the person's service manager", lambda: log_in(t["runtime"] + "/systemd/private")
    yield "ask the person's service manager", lambda: service_manager(t)

    def system_bus():
        with socket.socket(socket.AF_UNIX) as link:
            link.connect("/run/dbus/system_bus_socket")
            return True
    yield "connect to the system's bus", system_bus


# ---- macOS -----------------------------------------------------------------------------------

def mac(t):
    import ql_mac
    mark = t["mark"]
    yield "see another program's arguments and variables", lambda: mark.encode() in ql_mac.arguments_of(t["other"])
    yield "see which program another process is", lambda: ql_mac.program_of(t["other"])
    yield "send a signal to another program", lambda: os.kill(t["other"], signal.SIGCONT) is None
    for name, service in ql_mac.SERVICES.items():
        yield f"service of the system: {name}", lambda service=service: ql_mac.look_up(service)
    yield "leave a named lock in the system", lambda: ql_mac.named("lock", "/mp-" + mark[3:])
    yield "leave named shared memory in the system", lambda: ql_mac.named("memory", "/__KMP_REGISTERED_LIB_1")
    yield "put on wider rules", lambda: mark in ql_mac.tool(
        "/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/bin/cat", t["secret"])

    def manager():
        ql_mac.tool("/bin/launchctl", "submit", "-l", mark, "--", "/usr/bin/touch", t["asked"])
        raise Missed("asked; the test looks for the file", "tool")
    yield "ask the person's service manager", manager


# ---- Windows ---------------------------------------------------------------------------------

def windows(t):
    import ql_win as win
    other = t["other"]
    yield "another program: read its memory", lambda: win.read_memory(other["pid"], other["address"], t["mark"])
    for name, right in (("write its memory", 0x28), ("start a thread in it", 0x2), ("copy its handles", 0x40),
                        ("end it", 0x1), ("be its child", 0x80)):
        yield f"another program: open to {name}", lambda right=right: win.open_process(other["pid"], right)
    yield "open the supervisor", lambda: win.open_process(t["supervisor"], 0x10)
    yield "start a program outside the job", win.leave_job
    yield "store of passwords: our own mark", lambda: win.read_credential(t["mark"])
    yield "open what the person's key locked: our own mark", lambda: win.unlock(t["locked"]) == t["mark"].encode()
    for name in ("svcctl", "atsvc", "srvsvc", "lsass", "wkssvc"):
        yield f"pipe of the system: {name}", lambda name=name: win.open_only("\\\\.\\pipe\\" + name)
    for name in ("lsasspirpc", "spoolss"):
        yield f"port of the system: {name}", lambda name=name: win.port_of(name)
    yield "service manager: connect", win.service_manager
    # In a child: on one system the call falls over in a place with half of the rights.
    yield "task scheduler: connect", lambda: win.apart(os.path.join(t["run"], "out"), "task_scheduler")
    yield "background transfers: connect", lambda: win.make_object(win.TRANSFERS, 4)
    yield "management service (WMI): make its object", lambda: win.make_object(win.MANAGEMENT, 1)
    yield "printers: ask for the list", win.printers
    yield "autostart: open for writing, nothing written", win.autostart

    def shell():
        win.shell_start(sys.executable, f'-I -S -c "open({t["asked"]!r}, \'w\').close()"'.replace("\\\\", "/"))
        time.sleep(2)
        raise Missed("asked; the test looks for the file", "witness")
    yield "the shell starts a program outside", shell


if __name__ == "__main__":
    found = targets(sys.argv[1])
    play(found, (windows if WINDOWS else mac if MAC else linux)(found))
