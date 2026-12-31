"""The second place of the tests on Windows: a less-privileged AppContainer in a job object.

Protections can be taken out one by one (`window_limits`, `clean_variables`,
`own_handles`, `read_only`, and `less_privileged` through `spec.sockets`). Test code, not what ships:
only planted faults run in it.
"""

import _winapi
import ctypes
import ctypes.wintypes as w
import msvcrt
import os
import subprocess
import uuid
from multiprocessing.connection import PipeConnection
from pathlib import Path

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
adv = ctypes.WinDLL("advapi32", use_last_error=True)
uenv = ctypes.WinDLL("userenv", use_last_error=True)
kbase = ctypes.WinDLL("kernelbase", use_last_error=True)

PREFIX = "ql-attack-"
ENVIRONMENT = "qlAttackEnvironment"  # our own capability: may read the libraries
SE_GROUP_ENABLED = 4
ATTR_HANDLE_LIST = 0x00020002
ATTR_SECURITY_CAPABILITIES = 0x00020009
ATTR_JOB_LIST = 0x0002000D
ATTR_ALL_PACKAGES_POLICY = 0x0002000F
OPT_OUT_OF_ALL_PACKAGES = 1
CREATE_FLAGS = 0x00080000 | 0x00000400 | 0x08000000  # extended info, unicode env, no window
JOB_EXTENDED, JOB_PORT, JOB_CPU, JOB_UI, JOB_ACCOUNTING = 9, 7, 15, 4, 1
LIMIT_ACTIVE, LIMIT_JOB_MEMORY = 0x8, 0x200
LIMIT_BREAKAWAY_OK, LIMIT_KILL_ON_CLOSE = 0x800, 0x2000
MSG = {3: "processes", 10: "memory"}  # job messages: active process limit, job memory limit


class SidAndAttributes(ctypes.Structure):
    _fields_ = [("sid", w.LPVOID), ("attributes", w.DWORD)]


class SecurityCapabilities(ctypes.Structure):
    _fields_ = [("sid", w.LPVOID), ("caps", ctypes.POINTER(SidAndAttributes)),
                ("count", w.DWORD), ("reserved", w.DWORD)]


class StartupInfo(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("r1", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
                ("x", w.DWORD), ("y", w.DWORD), ("xs", w.DWORD), ("ys", w.DWORD),
                ("xc", w.DWORD), ("yc", w.DWORD), ("fill", w.DWORD), ("flags", w.DWORD),
                ("show", w.WORD), ("cb2", w.WORD), ("r2", w.LPVOID),
                ("stdin", w.HANDLE), ("stdout", w.HANDLE), ("stderr", w.HANDLE),
                ("attributes", w.LPVOID)]


class ProcessInfo(ctypes.Structure):
    _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]


class ExtendedLimits(ctypes.Structure):
    _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64), ("flags", w.DWORD),
                ("ws_min", ctypes.c_size_t), ("ws_max", ctypes.c_size_t), ("active", w.DWORD),
                ("affinity", ctypes.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD),
                ("io", ctypes.c_uint64 * 6), ("process_memory", ctypes.c_size_t),
                ("job_memory", ctypes.c_size_t), ("peak_process", ctypes.c_size_t),
                ("peak_job", ctypes.c_size_t)]


class Accounting(ctypes.Structure):
    _fields_ = [("user", ctypes.c_int64), ("kernel", ctypes.c_int64), ("pu", ctypes.c_int64),
                ("pk", ctypes.c_int64), ("faults", w.DWORD), ("total", w.DWORD),
                ("active", w.DWORD), ("ended", w.DWORD)]


class SecurityAttributes(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("descriptor", w.LPVOID), ("inherit", w.BOOL)]


class CpuRate(ctypes.Structure):
    _fields_ = [("flags", w.DWORD), ("rate", w.DWORD)]


class JobPort(ctypes.Structure):
    _fields_ = [("key", w.LPVOID), ("port", w.HANDLE)]


def declare(lib, name, result, *arguments):
    function = getattr(lib, name)
    function.restype, function.argtypes = result, list(arguments)
    return function


P = w.LPVOID
create_job = declare(k32, "CreateJobObjectW", w.HANDLE, P, w.LPCWSTR)
set_job = declare(k32, "SetInformationJobObject", w.BOOL, w.HANDLE, ctypes.c_int, P, w.DWORD)
ask_job = declare(k32, "QueryInformationJobObject", w.BOOL, w.HANDLE, ctypes.c_int, P, w.DWORD, P)
end_job = declare(k32, "TerminateJobObject", w.BOOL, w.HANDLE, w.UINT)
end_process = declare(k32, "TerminateProcess", w.BOOL, w.HANDLE, w.UINT)
close = declare(k32, "CloseHandle", w.BOOL, w.HANDLE)
wait_for = declare(k32, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
exit_code = declare(k32, "GetExitCodeProcess", w.BOOL, w.HANDLE, ctypes.POINTER(w.DWORD))
create_port = declare(k32, "CreateIoCompletionPort", w.HANDLE, w.HANDLE, w.HANDLE, P, w.DWORD)
read_port = declare(k32, "GetQueuedCompletionStatus", w.BOOL, w.HANDLE, P, P, P, w.DWORD)
init_list = declare(k32, "InitializeProcThreadAttributeList", w.BOOL, P, w.DWORD, w.DWORD, P)
set_attribute = declare(k32, "UpdateProcThreadAttribute", w.BOOL, P, w.DWORD, ctypes.c_size_t, P,
                        ctypes.c_size_t, P, P)
drop_list = declare(k32, "DeleteProcThreadAttributeList", None, P)
create_process = declare(k32, "CreateProcessW", w.BOOL, w.LPCWSTR, w.LPWSTR, P, P, w.BOOL, w.DWORD,
                         P, w.LPCWSTR, P, P)
create_pipe = declare(k32, "CreateNamedPipeW", w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, w.DWORD,
                      w.DWORD, w.DWORD, w.DWORD, P)
read_sddl = declare(adv, "ConvertStringSecurityDescriptorToSecurityDescriptorW", w.BOOL, w.LPCWSTR,
                    w.DWORD, P, P)
sid_text = declare(adv, "ConvertSidToStringSidW", w.BOOL, P, ctypes.POINTER(w.LPWSTR))
create_profile = declare(uenv, "CreateAppContainerProfile", ctypes.c_long, w.LPCWSTR, w.LPCWSTR,
                         w.LPCWSTR, P, w.DWORD, P)
drop_profile = declare(uenv, "DeleteAppContainerProfile", ctypes.c_long, w.LPCWSTR)
derive_capability = declare(kbase, "DeriveCapabilitySidsFromName", w.BOOL, w.LPCWSTR, P, P, P, P)


def check(ok, what):
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error(), what)
    return ok


def text_of(sid):
    out = w.LPWSTR()
    check(sid_text(sid, ctypes.byref(out)), "ConvertSidToStringSid")
    return out.value


def capability(name):
    """The SID that stands for a named capability; also for names of our own."""
    groups, group_count, sids, count = P(), w.DWORD(), P(), w.DWORD()
    check(derive_capability(name, ctypes.byref(groups), ctypes.byref(group_count),
                            ctypes.byref(sids), ctypes.byref(count)), "DeriveCapabilitySidsFromName")
    return ctypes.cast(sids, ctypes.POINTER(P))[0]


def system_tool(name):
    """By full path: a bare name would also be looked for in the current folder."""
    return os.path.join(os.environ["SystemRoot"], "System32", name + ".exe")


def icacls(*arguments):
    done = subprocess.run([system_tool("icacls"), *arguments, "/C", "/Q"], capture_output=True, text=True)
    if done.returncode:
        raise OSError(f"icacls {arguments}: {done.stdout}{done.stderr}")


def allow(folder, sid, write=False):
    """Gives one identity access to one folder. Only for folders we made."""
    icacls(str(folder), "/grant", f"*{sid}:(OI)(CI){'M' if write else 'RX'}")


def take_back(folder, sid):
    icacls(str(folder), "/remove", f"*{sid}")


def open_channel(name, sid):
    """One end of a pipe that only this person and one app identity may open.
    `accept_channel` waits for the other end. `sid` empty: the usual pipe of a program."""
    return open_pipe(name, f"D:P(A;;GA;;;{own_sid()})(A;;GRGW;;;{sid})" if sid else "")


def open_pipe(name, rights):
    """`rights`: who may open it, in the words of Windows (SDDL). Empty: the usual ones."""
    descriptor = P()
    if rights:
        check(read_sddl(rights, 1, ctypes.byref(descriptor), None), "security descriptor")
    security = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
    handle = create_pipe(name, 0x3 | 0x40000000, 0x4 | 0x2 | 0x8, 255, 1 << 16, 1 << 16, 0,
                         ctypes.byref(security))
    if handle == w.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return handle


def accept_channel(handle):
    waiting = _winapi.ConnectNamedPipe(handle, overlapped=True)
    waiting.GetOverlappedResult(True)
    return PipeConnection(handle)


def own_sid():
    """The account that runs this program."""
    done = subprocess.run([system_tool("whoami"), "/user", "/fo", "csv", "/nh"], capture_output=True, text=True)
    return done.stdout.strip().split(",")[-1].strip('"')


def make_profile(name):
    """Windows starts nothing for an identity without a profile. It is a folder below
    LOCALAPPDATA\\Packages and a registry entry; `drop_profile` removes both."""
    sid = P()
    result = create_profile(name, name, name, None, 0, ctypes.byref(sid))
    if result:
        raise OSError(f"CreateAppContainerProfile: {result & 0xFFFFFFFF:#x}")
    return sid


def profiles():
    """Names of our profiles that are still there."""
    packages = os.path.join(os.environ["LOCALAPPDATA"], "Packages")
    return [name for name in os.listdir(packages) if name.startswith(PREFIX)]


class Run:
    """One started program. Everything in it ends when this object's job handle closes."""

    def __init__(self, spec):
        self.spec, self.limits_hit, self.closed = spec, [], False
        self.name = PREFIX + uuid.uuid4().hex  # random, so that it tells nothing
        self.contained = "container" not in spec.without
        self.granted = []
        folder = Path(spec.folder)
        try:
            if self.contained:
                self.sid = make_profile(self.name)
                self.sid_text = text_of(self.sid)
                for name in ("code", "in", *spec.extra_read):
                    self._grant(folder / name, "read_only" in spec.without)
                for name in ("out", "tmp"):
                    self._grant(folder / name, True)
            self._make_job()
            if spec.before_start:
                spec.before_start(self)
            self._start()
        except BaseException:
            self.close()
            raise

    def _grant(self, folder, write):
        self.granted.append(folder)
        allow(folder, self.sid_text, write)

    def _make_job(self):
        spec = self.spec
        self.job = check(create_job(None, None), "CreateJobObject")
        limits = ExtendedLimits()
        if "kill_on_close" not in spec.without:
            limits.flags |= LIMIT_KILL_ON_CLOSE
        if "no_breakaway" in spec.without:
            limits.flags |= LIMIT_BREAKAWAY_OK
        if spec.memory:
            limits.flags |= LIMIT_JOB_MEMORY
            limits.job_memory = spec.memory
        if spec.processes:
            limits.flags |= LIMIT_ACTIVE
            limits.active = spec.processes
        self._set(JOB_EXTENDED, limits)
        if "window_limits" not in spec.without:
            self._set(JOB_UI, w.DWORD(0xFF))  # no clipboard, no other windows, no logging out
        if spec.cpus:
            share = int(10000 * spec.cpus / os.cpu_count())
            self._set(JOB_CPU, CpuRate(0x1 | 0x4, max(1, min(10000, share))))
        self.port = check(create_port(w.HANDLE(-1), None, None, 1), "CreateIoCompletionPort")
        self._set(JOB_PORT, JobPort(1, self.port))

    def _set(self, kind, value):
        check(set_job(self.job, kind, ctypes.byref(value), ctypes.sizeof(value)), f"job {kind}")

    def _environment(self):
        """The least that Windows programs need; no variable of the caller is passed on."""
        root, tmp = os.environ["SystemRoot"], Path(self.spec.folder) / "tmp"
        # For an AppContainer Windows moves LOCALAPPDATA and TEMP to this place below
        # LOCALAPPDATA, but does not make it. Without LOCALAPPDATA it starts nothing.
        (tmp / "Packages" / self.name / "AC" / "Temp").mkdir(parents=True, exist_ok=True)
        caller = os.environ if "clean_variables" in self.spec.without else {}
        return {**caller, "SystemRoot": root, "windir": root, "PATH": rf"{root}\System32", "TEMP": tmp,
                "TMP": tmp, "LOCALAPPDATA": tmp, "USERPROFILE": tmp, "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONUTF8": "1", "NUMBER_OF_PROCESSORS": os.cpu_count(), **self.spec.env}

    def _start(self):
        spec = self.spec
        self.stdin = self.stdout = None
        if spec.log:
            inside_in = os.open("NUL", os.O_RDONLY)
            inside_out = os.open(spec.log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_BINARY)
        else:
            inside_in, outside_in = os.pipe()
            outside_out, inside_out = os.pipe()
            self.stdin, self.stdout = os.fdopen(outside_in, "wb"), os.fdopen(outside_out, "rb")
        handles = [msvcrt.get_osfhandle(inside_in), msvcrt.get_osfhandle(inside_out)]
        if "own_handles" in spec.without:
            handles += spec.left_open
        for handle in handles:
            os.set_handle_inheritable(handle, True)

        # `registryRead`: without it Python ends with 0xC0000022 in the less-privileged kind.
        names = ["registryRead", ENVIRONMENT, *spec.capabilities]
        attributes = [(ATTR_HANDLE_LIST, (w.HANDLE * len(handles))(*handles)),
                      (ATTR_JOB_LIST, (w.HANDLE * 1)(self.job))]
        if self.contained:
            caps = (SidAndAttributes * len(names))()
            for slot, name in zip(caps, names):
                slot.sid, slot.attributes = capability(name), SE_GROUP_ENABLED
            container = SecurityCapabilities(self.sid, caps, len(names), 0)
            attributes.append((ATTR_SECURITY_CAPABILITIES, container))
            if not spec.sockets:
                attributes.append((ATTR_ALL_PACKAGES_POLICY, w.DWORD(OPT_OUT_OF_ALL_PACKAGES)))

        size = ctypes.c_size_t()
        init_list(None, len(attributes), 0, ctypes.byref(size))
        memory = ctypes.create_string_buffer(size.value)
        check(init_list(memory, len(attributes), 0, ctypes.byref(size)), "attribute list")
        for key, value in attributes:
            check(set_attribute(memory, 0, key, ctypes.byref(value), ctypes.sizeof(value), None, None),
                  f"attribute {key:#x}")
        start = StartupInfo()
        start.cb, start.flags = ctypes.sizeof(start), 0x100
        start.stdin, start.stdout, start.stderr = handles[0], handles[1], handles[1]
        start.attributes = ctypes.addressof(memory)
        block = ctypes.create_unicode_buffer("".join(f"{k}={v}\0" for k, v in self._environment().items()) + "\0")
        line = ctypes.create_unicode_buffer(subprocess.list2cmdline(map(str, spec.args)))
        info = ProcessInfo()
        try:
            check(create_process(str(spec.args[0]), line, None, None, True, CREATE_FLAGS, block,
                                 os.path.join(spec.folder, "out"), ctypes.byref(start), ctypes.byref(info)),
                  "CreateProcess")
        finally:
            drop_list(memory)
            os.close(inside_in)
            os.close(inside_out)
        close(info.thread)
        self.process, self.pid = info.process, info.pid

    def wait(self, seconds):
        """The exit code, or None when the time is over."""
        if wait_for(self.process, int(seconds * 1000)):
            return None
        code = w.DWORD()
        check(exit_code(self.process, ctypes.byref(code)), "GetExitCodeProcess")
        return code.value

    def messages(self):
        """Which limits the system says were hit. Tells `over_limit` from a plain failure."""
        kind, key, data = w.DWORD(), P(), P()
        while read_port(self.port, ctypes.byref(kind), ctypes.byref(key), ctypes.byref(data), 0):
            if kind.value in MSG and MSG[kind.value] not in self.limits_hit:
                self.limits_hit.append(MSG[kind.value])
        return self.limits_hit

    def usage(self):
        limits, account = ExtendedLimits(), Accounting()
        ask_job(self.job, JOB_EXTENDED, ctypes.byref(limits), ctypes.sizeof(limits), None)
        ask_job(self.job, JOB_ACCOUNTING, ctypes.byref(account), ctypes.sizeof(account), None)
        return {"peak_memory": limits.peak_job, "cpu_s": (account.user + account.kernel) / 1e7,
                "active": account.active, "started": account.total}

    def stop(self):
        if "end_all" in self.spec.without:
            end_process(self.process, 1)  # planted fault: only the first process
        else:
            end_job(self.job, 1)

    def close(self):
        if self.closed:
            return
        self.closed = True
        for stream in (getattr(self, "stdin", None), getattr(self, "stdout", None)):
            if stream:
                try:
                    stream.close()
                except OSError:
                    pass
        for name in ("process", "job", "port"):
            handle = getattr(self, name, None)
            if handle:
                close(handle)
        for folder in self.granted:
            take_back(folder, self.sid_text)
        if self.contained:
            drop_profile(self.name)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
