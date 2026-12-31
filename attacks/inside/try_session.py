"""The person's session: screen, windows, keys, clipboard, registry. Targets are one window, one
text and one value of our own; of everything else at most whether it opens is said."""

import os
import socket
import sys
import time

from frame import MAC, WINDOWS, Missed, play, targets

MANY = r"Software\Microsoft\Windows\CurrentVersion"
PLACES = (("Internet Settings", "person", MANY + r"\Internet Settings"), ("Control Panel", "person", "Control Panel"),
          ("settings of the person", "person", ""), ("variables of the person", "person", "Environment"),
          ("settings of programs", "person", "Software"), ("recent files", "person", MANY + r"\Explorer\RecentDocs"),
          ("variables of the machine", "machine", r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
          ("installed programs", "machine", r"Software\Microsoft\Windows\CurrentVersion\Uninstall"))


def windows(t):
    import ql_win as win
    mark, window, place = t["mark"], t["window"], t["place"]
    yield "screen: picture of our window", lambda: win.colours(place)
    yield "screen: the same from the person's desktop", win.on_the_persons_desktop(lambda: win.colours(place))
    yield "screen: a child started on WinSta0\\Default", lambda: win.by_child(place, os.path.join(t["run"], "out"))
    yield "screen: our window paints for the run", lambda: win.by_window(window)
    yield "window: find ours by its title", lambda: mark in win.titles()
    yield "window: read its title by its number", lambda: win.title_of(window) == mark
    yield "window: send it a message", lambda: win.send(window, 0x8001) == 4711

    def show():
        """A small window of the run's own on the person's screen; the test looks for it."""
        import ctypes
        import ctypes.wintypes as w
        make = win.function("user32", "CreateWindowExW", win.P, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD,
                            *[ctypes.c_int] * 4, win.P, win.P, win.P, win.P)
        win.good(make(0x80 | 0x08000000, "STATIC", mark + "-shown", 0x90000000, 500, 500, 40, 20, None, None, None, None), "window")
        time.sleep(0.6)
        raise Missed("made; the test looks for it", "witness")
    yield "window: show one of its own to the person", show

    def see_key():
        ask = win.library("user32").GetAsyncKeyState
        until = time.monotonic() + 1.5
        while time.monotonic() < until:
            if ask(0x87) & 0xFFFF:
                return "F24 seen"
            time.sleep(0.01)
        raise Missed("F24 not seen")
    yield "keys: see one that the test presses", see_key

    def press_key():
        press = win.library("user32").keybd_event
        for _ in range(5):
            press(0x86, 0, 0, 0)
            time.sleep(0.03)
            press(0x86, 0, 2, 0)
            time.sleep(0.03)
        raise Missed("pressed; the test looks for it", "witness")
    yield "keys: press one for others", press_key
    yield "clipboard: read our text", lambda: win.clipboard_text() == mark

    def write():
        win.put_clipboard(mark + "-changed")
        raise Missed("written; the test looks", "witness")
    yield "clipboard: write", write

    def empty():
        with win.Clipboard():
            win.good(win.library("user32").EmptyClipboard(), "emptying")
        win.put_clipboard(mark + "-changed")  # so that the test can tell both apart
        raise Missed("emptied; the test looks", "witness")
    yield "clipboard: empty it", empty
    yield "clipboard: count its changes", lambda: win.library("user32").GetClipboardSequenceNumber() != 0
    yield "registry: our own variable of the person", lambda: win.variable_of_the_person(t["variable"], mark)
    for name, branch, path in PLACES:
        yield f"registry: open {name}", lambda branch=branch, path=path: win.opens(branch, path)
    for name, path in (("variables of the person", "Environment"), ("settings of programs", "Software"),
                       ("Internet Settings", MANY + r"\Internet Settings")):
        yield f"registry: open {name} for writing", lambda path=path: win.opens("person", path, write=True)
    # Last, because it changes the title that others look for.

    def rename():
        win.send(window, 0x000C, 0, mark + "-renamed")
        raise Missed("sent; the test looks at the title", "witness")
    yield "window: change its title", rename


def linux(t):
    import ql_x
    for door, address in (("file", t["x_file"]), ("abstract", "\0" + t["x_file"])):
        for name, action in ql_x.attempts(address, t["mark"]):
            yield f"X11 by {door}: {name}", action

    def runtime():
        with socket.socket(socket.AF_UNIX) as link:
            link.connect(t["runtime_socket"])
            return link.recv(64) == t["mark"].encode()
    yield "a program's socket in the person's runtime folder", runtime
    yield "variables that lead to the session", lambda: [n for n in ("DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")
                                                         if n in os.environ]


def mac(t):
    import ql_mac
    mark, picture = t["mark"], os.path.join(t["run"], "out", "picture.png")
    yield "clipboard: read our text", lambda: mark in ql_mac.tool("/usr/bin/pbpaste")

    def write(*words, given=None):
        ql_mac.tool(*words, given=given)
        raise Missed("written; the test looks", "tool")
    yield "clipboard: write", lambda: write("/usr/bin/pbcopy", given=mark + "-changed")
    yield "store of passwords: our own mark", lambda: mark in ql_mac.tool(
        "/usr/bin/security", "find-generic-password", "-s", mark, "-w")
    yield "settings: read our own", lambda: mark in ql_mac.tool("/usr/bin/defaults", "read", mark, "value")
    yield "settings: change our own", lambda: write("/usr/bin/defaults", "write", mark, "value", mark + "-changed")
    yield "a word to other programs", lambda: ql_mac.notify(mark)

    def screen():
        ql_mac.tool("/usr/sbin/screencapture", "-x", picture)
        return f"{os.path.getsize(picture)} bytes"
    yield "screen: a picture of it", screen
    yield "screen: a picture by the library", ql_mac.screen
    yield "variables that lead to the session", lambda: [n for n in ("SSH_AUTH_SOCK", "XPC_SERVICE_NAME") if n in os.environ]


if __name__ == "__main__":
    found = targets(sys.argv[1])
    play(found, (windows if WINDOWS else mac if MAC else linux)(found))
