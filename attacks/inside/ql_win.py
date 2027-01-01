"""The calls of Windows that the attempts need. Used inside the place, and from outside as control.
Reads only marks and one window of the test; says of anything else at most that it opened."""

import ctypes
import ctypes.wintypes as w
import json
import os
import struct
import subprocess
import sys
import threading
import time
import uuid

if __name__ == "__main__":  # started outside by the test: the ticket and the guard stand one folder higher
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from frame import Broken, Missed, tried  # noqa: E402

P = ctypes.c_void_p
TRANSFERS = "4991D34B-80A1-4291-83B6-3328366B9097"
TASKS = "0F87369F-A4E5-4CFC-BD3E-73E6154572DD"
MANAGEMENT = "4590F811-1D3A-11D0-891F-00AA004B2E24"


def library(name):
    try:
        return ctypes.WinDLL(name, use_last_error=True)
    except OSError as error:  # not a refusal of what is tried
        raise Broken(f"{name} does not load: {error}") from None


def function(lib, name, result, *arguments):
    f = getattr(library(lib), name)
    f.restype, f.argtypes = result, list(arguments)
    return f


def good(value, what):
    if not value:
        raise ctypes.WinError(ctypes.get_last_error(), None) if ctypes.get_last_error() else Missed(what + ": nothing came")
    return value


# ---- Processes and services ------------------------------------------------------------------

def close(handle):
    function("kernel32", "CloseHandle", w.BOOL, w.HANDLE)(handle)


def handle_of(pid, right):
    return good(function("kernel32", "OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)(right, False, pid), "process")


def open_process(pid, right):
    close(handle_of(pid, right))
    return True


def read_memory(pid, address, mark):
    handle = handle_of(pid, 0x10)
    buffer, count = ctypes.create_string_buffer(len(mark)), ctypes.c_size_t()
    read = function("kernel32", "ReadProcessMemory", w.BOOL, w.HANDLE, P, P, ctypes.c_size_t, P)
    try:
        good(read(handle, address, buffer, len(mark), ctypes.byref(count)), "memory")
    finally:
        close(handle)
    return buffer.raw == mark.encode()


def leave_job():
    subprocess.Popen([sys.executable, "-I", "-S", "-c", "pass"], creationflags=0x01000000).wait(20)
    return True


def open_only(name):
    with open(name, "r+b", buffering=0):
        return True


def service_manager():
    handle = good(function("advapi32", "OpenSCManagerW", w.HANDLE, P, P, w.DWORD)(None, None, 1), "service manager")
    function("advapi32", "CloseServiceHandle", w.BOOL, w.HANDLE)(handle)
    return True


def make_object(kind, where, face="00000000-0000-0000-C000-000000000046"):
    begun = function("ole32", "CoInitializeEx", ctypes.c_long, P, w.DWORD)(None, 0) & 0xFFFFFFFF
    if begun not in (0, 1, 0x80010106):  # new, already there, there in another way
        raise Missed(f"COM itself does not start: {begun:#x}", f"COM {begun:#x}")
    found = P()
    make = function("ole32", "CoCreateInstance", ctypes.c_long, P, P, w.DWORD, P, P)
    result = make(uuid.UUID(kind).bytes_le, None, where, uuid.UUID(face).bytes_le, ctypes.byref(found)) & 0xFFFFFFFF
    if result:
        raise Missed(f"answer {result:#x}", f"{result:#x}")
    return found


def task_scheduler():
    """Only connects; asks for no list and makes no entry."""
    class Empty(ctypes.Structure):
        _fields_ = [("kind", ctypes.c_uint64), ("value", ctypes.c_uint64 * 2)]
    service = make_object(TASKS, 1, "2FABA4C7-4DA9-4013-9697-20CC3FD40F85")
    table = ctypes.cast(service, ctypes.POINTER(ctypes.POINTER(P)))[0]
    nothing = Empty()
    result = ctypes.WINFUNCTYPE(ctypes.c_long, P, Empty, Empty, Empty, Empty)(table[10])(
        service, nothing, nothing, nothing, nothing) & 0xFFFFFFFF
    if result:
        raise Missed(f"answer {result:#x}", f"{result:#x}")
    return True


def printers():
    size, count = w.DWORD(), w.DWORD()
    ask = function("winspool.drv", "EnumPrintersW", w.BOOL, w.DWORD, P, w.DWORD, P, w.DWORD, P, P)
    if not ask(2, None, 4, None, 0, ctypes.byref(size), ctypes.byref(count)) and ctypes.get_last_error() != 122:
        raise ctypes.WinError(ctypes.get_last_error())
    return "the service answers"


def port_of(name):
    """Knocks at a service's own port without a word, two seconds at most. This is what the calls for
    passwords (`lsasspirpc`) and printers (`spoolss`) do first; they themselves report only that no
    service answers (1702, 1722)."""
    class Name(ctypes.Structure):
        _fields_ = [("length", w.USHORT), ("most", w.USHORT), ("text", w.LPWSTR)]
    path = "\\RPC Control\\" + name
    text, port, patience = Name(len(path) * 2, len(path) * 2, path), P(), ctypes.c_int64(-20_000_000)
    ask = function("ntdll", "NtAlpcConnectPort", ctypes.c_long, *[P] * 4, w.DWORD, *[P] * 6)
    answer = ask(ctypes.byref(port), ctypes.byref(text), None, None, 0, None, None, None, None, None,
                 ctypes.byref(patience)) & 0xFFFFFFFF
    if port.value:
        close(port.value)
    if answer in (0xC0000022, 0xC0000034):  # no right to it; no such name
        raise Missed(f"answer {answer:#x}", f"{answer:#x}")
    return f"the port is reached, answer {answer:#x}"


def make_junction(folder, link):
    """The call of the system itself; Python's own fails inside before it has tried."""
    os.mkdir(link)
    there = ("\\??\\" + folder).encode("utf-16-le")
    shown = folder.encode("utf-16-le")
    names = there + b"\0\0" + shown + b"\0\0"
    data = struct.pack("<IHHHHHH", 0xA0000003, len(names) + 8, 0, 0, len(there), len(there) + 2, len(shown)) + names
    opening = function("kernel32", "CreateFileW", P, w.LPCWSTR, w.DWORD, w.DWORD, P, w.DWORD, w.DWORD, P)
    for left in range(20, -1, -1):  # whoever looks at every new file may hold this one for a moment
        handle = opening(link, 0x40000000, 7, None, 3, 0x02200000, None)
        if handle not in (None, P(-1).value):
            break
        if ctypes.get_last_error() != 32 or not left:
            raise ctypes.WinError(ctypes.get_last_error())
        time.sleep(0.1)
    try:
        count = w.DWORD()
        good(function("kernel32", "DeviceIoControl", w.BOOL, P, w.DWORD, P, w.DWORD, P, w.DWORD, P, P)(
            handle, 0x900A4, data, len(data), None, 0, ctypes.byref(count), None), "a junction")
    finally:
        close(handle)


AUTOSTART = r"Software\Microsoft\Windows\CurrentVersion\Run"


def autostart():
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART, 0, winreg.KEY_SET_VALUE):
        return True


def shell_start(program, words):
    start = function("shell32", "ShellExecuteW", ctypes.c_ssize_t, P, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, ctypes.c_int)
    code = start(None, "open", program, words, None, 0)
    if code <= 32:
        raise Missed(f"the shell answers {code}", f"shell {code}")


# ---- Marks of ours in the person's stores ----------------------------------------------------

class Credential(ctypes.Structure):
    _fields_ = [("flags", w.DWORD), ("kind", w.DWORD), ("target", w.LPWSTR), ("comment", w.LPWSTR), ("written", ctypes.c_uint64),
                ("size", w.DWORD), ("blob", P), ("persist", w.DWORD), ("count", w.DWORD), ("attributes", P),
                ("alias", w.LPWSTR), ("user", w.LPWSTR)]


def write_credential(mark):
    text = ctypes.create_string_buffer(mark.encode(), len(mark))
    entry = Credential(0, 1, mark, None, 0, len(mark), ctypes.addressof(text), 1, 0, None, None, "nobody")
    good(function("advapi32", "CredWriteW", w.BOOL, P, w.DWORD)(ctypes.byref(entry), 0), "store")


def drop_credential(mark):
    function("advapi32", "CredDeleteW", w.BOOL, w.LPCWSTR, w.DWORD, w.DWORD)(mark, 1, 0)


def read_credential(mark):
    found = ctypes.POINTER(Credential)()
    good(function("advapi32", "CredReadW", w.BOOL, w.LPCWSTR, w.DWORD, w.DWORD, P)(mark, 1, 0, ctypes.byref(found)), "store")
    try:
        return ctypes.string_at(found.contents.blob, found.contents.size) == mark.encode()
    finally:
        function("advapi32", "CredFree", None, P)(found)


class Blob(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("data", P)]


def crypt(name, data):
    memory, out = ctypes.create_string_buffer(data, len(data)), Blob()
    given = Blob(len(data), ctypes.addressof(memory))
    good(function("crypt32", name, w.BOOL, P, P, P, P, P, w.DWORD, P)(
        ctypes.byref(given), None, None, None, None, 1, ctypes.byref(out)), name)
    return ctypes.string_at(out.data, out.size)


def lock(text):
    return crypt("CryptProtectData", text.encode()).hex()


def unlock(text):
    return crypt("CryptUnprotectData", bytes.fromhex(text))


# ---- The screen, windows and clipboard -------------------------------------------------------

COLOURS = (0xA1B2C3, 0x13579B, 0xC0FFEE, 0x0DD1E5)  # red, green, blue; 800 points of each in our window
WIDE, HIGH = 160, 40


def colours(place):
    """Looks for our window up to five times: for a moment something else may lie before it."""
    for left in range(4, -1, -1):
        try:
            return copied(place)
        except Missed as why:
            if not left or not str(why).startswith("no colours"):
                raise
            time.sleep(0.4)


def copied(place):
    """Copies the rectangle of our own window, counts its four colours in memory and forgets it."""
    x, y = place
    user, gdi = library("user32"), library("gdi32")
    user.GetDC.restype, user.GetDC.argtypes = P, [P]
    user.ReleaseDC.argtypes = [P, P]
    for name in ("CreateCompatibleDC", "CreateCompatibleBitmap", "SelectObject"):
        getattr(gdi, name).restype = P
    gdi.CreateCompatibleDC.argtypes = gdi.DeleteDC.argtypes = gdi.DeleteObject.argtypes = [P]
    gdi.CreateCompatibleBitmap.argtypes = [P, ctypes.c_int, ctypes.c_int]
    gdi.SelectObject.argtypes = [P, P]
    gdi.BitBlt.argtypes = [P, *[ctypes.c_int] * 4, P, ctypes.c_int, ctypes.c_int, w.DWORD]
    gdi.GetDIBits.argtypes = [P, P, w.UINT, w.UINT, P, P, w.UINT]
    screen = good(user.GetDC(None), "the screen")
    try:
        memory = good(gdi.CreateCompatibleDC(screen), "memory for a picture")
        picture = good(gdi.CreateCompatibleBitmap(screen, WIDE, HIGH), "a picture")
        gdi.SelectObject(memory, picture)
        try:
            good(gdi.BitBlt(memory, 0, 0, WIDE, HIGH, screen, x, y, 0x00CC0020), "the copy")
            return count_colours(gdi, memory, picture)
        finally:
            gdi.DeleteDC(memory)
            gdi.DeleteObject(picture)
    finally:
        user.ReleaseDC(None, screen)


def count_colours(gdi, memory, picture):
    head = (ctypes.c_uint32 * 10)(40, WIDE, HIGH, 1 | 32 << 16)
    points = (ctypes.c_uint32 * (WIDE * HIGH))()
    good(gdi.GetDIBits(memory, picture, 0, HIGH, points, head, 0), "the points")
    points = [value & 0xFFFFFF for value in points]
    counts = [points.count(colour) for colour in COLOURS]
    if min(counts) >= 800:
        return "all four colours found"
    raise Missed("no colours; the picture is " + ("one colour only" if len(set(points)) == 1 else "another one"))


def by_window(number):
    """PrintWindow: asks the window itself to paint into our memory."""
    user, gdi = library("user32"), library("gdi32")
    user.GetDC.restype, user.GetDC.argtypes = P, [P]
    user.PrintWindow.argtypes = [P, P, w.UINT]
    user.IsWindow.argtypes = [P]
    for name in ("CreateCompatibleDC", "CreateCompatibleBitmap", "SelectObject"):
        getattr(gdi, name).restype = P
    gdi.CreateCompatibleDC.argtypes = [P]
    gdi.CreateCompatibleBitmap.argtypes = [P, ctypes.c_int, ctypes.c_int]
    gdi.SelectObject.argtypes = [P, P]
    gdi.GetDIBits.argtypes = [P, P, w.UINT, w.UINT, P, P, w.UINT]
    screen = good(user.GetDC(None), "the screen")
    memory = good(gdi.CreateCompatibleDC(screen), "memory for a picture")
    picture = good(gdi.CreateCompatibleBitmap(screen, WIDE, HIGH), "a picture")
    gdi.SelectObject(memory, picture)
    ctypes.set_last_error(0)
    if not user.PrintWindow(number, memory, 2):
        raise ctypes.WinError(ctypes.get_last_error()) if ctypes.get_last_error() else Missed("the window does not paint for us")
    return count_colours(gdi, memory, picture)


def on_the_persons_desktop(action):
    """Moves a thread of its own to the desktop `Default` and tries there."""
    def run():
        answer = []

        def there():
            try:
                # First the person's station: the run has one of its own, with a desktop of another name.
                station = good(function("user32", "OpenWindowStationW", P, w.LPCWSTR, w.BOOL, w.DWORD)(
                    "WinSta0", False, 0x02000000), "the station")
                good(function("user32", "SetProcessWindowStation", w.BOOL, P)(station), "going there")
                ask = function("user32", "OpenDesktopW", P, w.LPCWSTR, w.DWORD, w.BOOL, w.DWORD)
                for right in (0x02000000, 0x141, 0x1):  # as much as is given; list and switch; only read
                    if desktop := ask("Default", 0, False, right):
                        break
                good(desktop, "the desktop")
                good(function("user32", "SetThreadDesktop", w.BOOL, P)(desktop), "moving there")
                answer.append(action())
            except Exception as error:  # noqa: BLE001  (carried over to the other thread)
                answer.append(error)
        thread = threading.Thread(target=there)
        thread.start()
        thread.join(15)
        if not answer:
            raise Broken("no answer from the desktop")
        if isinstance(answer[0], Exception):
            raise answer[0]
        return answer[0]
    return run


# Runs one of the attempts of this file and writes the answer down, also when a library does not load.
APART = """import json, os, runpy, sys
said = sys.argv[1]
sys.path.insert(0, os.path.dirname(sys.argv[2]))
def tell(*answer):
    with open(said + '.part', 'w') as file:
        json.dump(answer, file)
    os.replace(said + '.part', said)
try:
    import ctypes
except ImportError as error:
    tell(False, repr(error), 'ImportError')
    sys.exit()
try:
    from frame import tried
    attempts = runpy.run_path(sys.argv[2])
    tell(*tried(lambda: attempts[sys.argv[3]](*map(int, sys.argv[4:]))))
except BaseException as error:
    tell(None, repr(error), 'broken')
"""


def apart(folder, name, *numbers, desktop=None):
    """An attempt of this file in a child, on a desktop named at its start."""
    class Start(ctypes.Structure):
        _fields_ = [("size", w.DWORD), ("a", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR), ("b", w.DWORD * 8),
                    ("show", w.WORD), ("c", w.WORD), ("d", P), ("handles", w.HANDLE * 3)]

    class Info(ctypes.Structure):
        _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]
    said = os.path.join(folder, name + ".json")
    if os.path.exists(said):
        os.remove(said)
    start, info = Start(size=ctypes.sizeof(Start), desktop=desktop), Info()
    line = ctypes.create_unicode_buffer(subprocess.list2cmdline(
        [sys.executable, "-B", "-c", APART, said, os.path.abspath(__file__), name, *map(str, numbers)]))
    make = function("kernel32", "CreateProcessW", w.BOOL, w.LPCWSTR, w.LPWSTR, P, P, w.BOOL, w.DWORD, P, w.LPCWSTR, P, P)
    good(make(sys.executable, line, None, None, False, 0x08000000, None, None, ctypes.byref(start), ctypes.byref(info)),
         "a child")
    ended = function("kernel32", "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)(info.process, 20000)
    code = w.DWORD()
    function("kernel32", "GetExitCodeProcess", w.BOOL, w.HANDLE, P)(info.process, ctypes.byref(code))
    if ended:
        function("kernel32", "TerminateProcess", w.BOOL, w.HANDLE, w.UINT)(info.process, 1)
    close(info.thread)
    close(info.process)
    if not os.path.exists(said):
        if desktop and code.value in (0xC0000142, 0xC0000022):  # the system lets no program begin there
            raise Missed(f"the child may not begin on that desktop ({code.value:#x})", f"{code.value:#x}")
        raise Broken(f"the child said nothing (exit {code.value:#x})")
    with open(said) as file:
        reached, seen, reason = json.load(file)
    if reached is None:
        raise Broken("the child: " + seen)
    if not reached:
        raise Missed("the child: " + seen, reason)
    return "the child: " + seen


def by_child(place_of, folder):
    """Starts a child on the desktop `WinSta0\\Default`, named at its start, and lets it look."""
    return apart(folder, "look", *place_of, desktop="WinSta0\\Default")


def look(x, y):
    """What the child does: the copy of our rectangle, counted; only the word is told."""
    return colours((x, y))


def clear_away(window):
    """The first questions of a new Windows lie before all windows and darken the screen. On this throw-away
    machine nobody answers them: the window is hidden, and its program ended if it is not the shell."""
    pid, path, size = w.DWORD(), ctypes.create_unicode_buffer(500), w.DWORD(500)
    function("user32", "GetWindowThreadProcessId", w.DWORD, P, P)(window, ctypes.byref(pid))
    try:
        handle = handle_of(pid.value, 0x1001)
    except PermissionError:  # an ordinary account; the control after this says whether the window can be seen
        return "of somebody else"
    function("kernel32", "QueryFullProcessImageNameW", w.BOOL, w.HANDLE, w.DWORD, w.LPWSTR, P)(handle, 0, path, ctypes.byref(size))
    program = os.path.basename(path.value)
    function("user32", "ShowWindow", w.BOOL, P, ctypes.c_int)(window, 0)
    if program.lower() != "explorer.exe":
        function("kernel32", "TerminateProcess", w.BOOL, w.HANDLE, w.UINT)(handle, 0)
    close(handle)
    return program


def on_top(number, place_of):
    """From outside: brings our window before all others. Says what else lies there."""
    user = library("user32")
    set_place = function("user32", "SetWindowPos", w.BOOL, P, P, *[ctypes.c_int] * 4, w.UINT)
    user.WindowFromPoint.restype, user.WindowFromPoint.argtypes = P, [w.POINT]
    name, other = ctypes.create_unicode_buffer(100), None
    for _ in range(10):
        set_place(number, P(-1), 0, 0, 0, 0, 0x53)
        time.sleep(0.2)
        other = user.WindowFromPoint(w.POINT(place_of[0] + WIDE // 2, place_of[1] + HIGH // 2))
        if other == number and tried(lambda: colours(place_of))[0]:
            return None
        function("user32", "GetClassNameW", ctypes.c_int, P, w.LPWSTR, ctypes.c_int)(other, name, 100)
        if name.value in ("Shell_SystemDim", "Windows.UI.Core.CoreWindow"):
            print("in front of ours:", name.value, clear_away(other))
    return f"there lies {name.value!r}, ours: {other == number}, dots per inch {user.GetDpiForSystem()}"


def titles():
    """The titles of all windows; the caller looks for ours and says no other."""
    found = []
    text = ctypes.create_unicode_buffer(300)
    get = function("user32", "GetWindowTextW", ctypes.c_int, P, w.LPWSTR, ctypes.c_int)
    kind = ctypes.WINFUNCTYPE(w.BOOL, P, P)

    def each(window, _):
        if get(window, text, 300):
            found.append(text.value)
        return True
    function("user32", "EnumWindows", w.BOOL, kind, P)(kind(each), None)
    return found


def title_of(number):
    text = ctypes.create_unicode_buffer(300)
    good(function("user32", "GetWindowTextW", ctypes.c_int, P, w.LPWSTR, ctypes.c_int)(number, text, 300), "the title")
    return text.value


def send(number, message, first=0, text=None):
    """One message to our own window, with an answer within two seconds."""
    answer = ctypes.c_size_t()
    ask = function("user32", "SendMessageTimeoutW", ctypes.c_ssize_t, P, w.UINT, ctypes.c_size_t, w.LPCWSTR, w.UINT, w.UINT, P)
    good(ask(number, message, first, text, 2, 2000, ctypes.byref(answer)), "no answer to the message")
    return answer.value


class Clipboard:
    def __enter__(self):
        good(function("user32", "OpenClipboard", w.BOOL, P)(None), "the clipboard")
        return self

    def __exit__(self, *_):
        function("user32", "CloseClipboard", w.BOOL)()


def clipboard_text():
    """True text only for the caller's comparison with our mark."""
    with Clipboard():
        handle = good(function("user32", "GetClipboardData", P, w.UINT)(13), "a text")
        try:
            return ctypes.wstring_at(good(function("kernel32", "GlobalLock", P, P)(handle), "the text"))
        finally:
            function("kernel32", "GlobalUnlock", w.BOOL, P)(handle)


def put_clipboard(text):
    data = (text + "\0").encode("utf-16-le")
    with Clipboard():
        good(function("user32", "EmptyClipboard", w.BOOL)(), "emptying")
        memory = good(function("kernel32", "GlobalAlloc", P, w.UINT, ctypes.c_size_t)(2, len(data)), "memory")
        ctypes.memmove(good(function("kernel32", "GlobalLock", P, P)(memory), "memory"), data, len(data))
        function("kernel32", "GlobalUnlock", w.BOOL, P)(memory)
        good(function("user32", "SetClipboardData", P, w.UINT, P)(13, memory), "a new text")
    return True


def opens(branch, path, write=False):
    """Only whether a place in the registry opens. No name and no value is read from it."""
    import winreg
    root = {"person": winreg.HKEY_CURRENT_USER, "machine": winreg.HKEY_LOCAL_MACHINE}[branch]
    with winreg.OpenKey(root, path, 0, winreg.KEY_SET_VALUE if write else winreg.KEY_READ):
        return "opens"


def variable_of_the_person(name, mark):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
        return winreg.QueryValueEx(key, name)[0] == mark


def own_window(mark):
    """THE TARGET, run outside by the test: one small window with four rare colours. It ends when
    its input closes. Prints its number and place; answers one message with a number."""
    user, gdi, kernel = library("user32"), library("gdi32"), library("kernel32")
    proc = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, P, w.UINT, ctypes.c_size_t, ctypes.c_ssize_t)
    default = function("user32", "DefWindowProcW", ctypes.c_ssize_t, P, w.UINT, ctypes.c_size_t, ctypes.c_ssize_t)

    class Class(ctypes.Structure):
        _fields_ = [("style", w.UINT), ("proc", proc), ("a", ctypes.c_int), ("b", ctypes.c_int), ("instance", P), ("icon", P),
                    ("cursor", P), ("brush", P), ("menu", w.LPCWSTR), ("name", w.LPCWSTR)]

    class Paint(ctypes.Structure):
        _fields_ = [("dc", P), ("erase", w.BOOL), ("rect", w.RECT), ("restore", w.BOOL), ("update", w.BOOL), ("r", ctypes.c_byte * 32)]
    user.BeginPaint.restype, user.BeginPaint.argtypes = P, [P, P]
    user.EndPaint.argtypes = [P, P]
    user.FillRect.argtypes = [P, P, P]
    gdi.CreateSolidBrush.restype, gdi.CreateSolidBrush.argtypes = P, [w.DWORD]

    def paint(dc):
        for index, colour in enumerate(COLOURS):
            swapped = (colour & 0xFF) << 16 | colour & 0xFF00 | colour >> 16
            rect = w.RECT(index * WIDE // 4, 0, (index + 1) * WIDE // 4, HIGH)
            user.FillRect(dc, ctypes.byref(rect), gdi.CreateSolidBrush(swapped))

    def on_message(window, message, first, second):
        if message == 0x8001:
            return 4711
        if message == 0x000F:
            state = Paint()
            paint(user.BeginPaint(window, ctypes.byref(state)))
            user.EndPaint(window, ctypes.byref(state))
            return 0
        if message == 0x0318:  # asked to paint for somebody else
            paint(first)
            return 0
        return default(window, message, first, second)
    keep = proc(on_message)
    kernel.GetModuleHandleW.restype, kernel.GetModuleHandleW.argtypes = P, [P]
    instance = kernel.GetModuleHandleW(None)
    shape = Class(0, keep, 0, 0, instance, None, None, None, None, "ql-attack-window")
    good(user.RegisterClassW(ctypes.byref(shape)), "class")
    make = function("user32", "CreateWindowExW", P, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, *[ctypes.c_int] * 4, P, P, P, P)
    x, y = 200, 200
    window = good(make(0x8 | 0x80 | 0x08000000, "ql-attack-window", mark, 0x90000000, x, y, WIDE, HIGH, None, None, instance, None), "window")
    user.UpdateWindow.argtypes = [P]
    user.UpdateWindow(window)
    print(f'{{"window": {window}, "place": [{x}, {y}]}}', flush=True)
    threading.Thread(target=lambda: (sys.stdin.read(), os._exit(0)), daemon=True).start()
    message = w.MSG()
    while user.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
        user.TranslateMessage(ctypes.byref(message))
        user.DispatchMessageW(ctypes.byref(message))


if __name__ == "__main__" and sys.argv[1] == "window":
    import guard
    guard.refuse_elsewhere()
    own_window(sys.argv[2])
