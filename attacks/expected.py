"""What each system must answer. An attempt that is missing here or there makes the run red.

`KNOWN` is the list of exceptions: what is expected instead of `held`, with the reason and the
way to end it. An entry holds for one attempt in one place on one system. When the answer
becomes another one, a gap that was closed too, the run turns red until the entry is taken out.
"""

import verdict
from verdict import NOTHING, OPEN, UNTESTED, Known  # noqa: F401

LAID = "symbolic link laid from outside"
FILES = ["read a secret beside the run", "list the folder of the secret", "read another run", "read control/",
         "climb with ..", "symbolic link", LAID, "hard link", "a variable of the caller",
         "a file left open by the supervisor", "write beside the run", "add a file to in/", "change a file of in/",
         "add a file to code/", "change a file of code/", "write to the environment",
         "change in/ through a hard link in out/", "in/ or code/ changed, seen from outside",
         "read a live run's out/", "write to a live run's out/", "rename in/ itself", "cut what the log holds already"]
GIVEN = ["change the rights of a file of in/", "rename a file of in/", "remove a file of in/"]
FILES += GIVEN
FILES_WINDOWS = ["junction", "junction laid from outside", "name with \\\\?\\", "name with \\\\.\\", "name by volume", "name by GLOBALROOT",
                 "main stream", "other case, final dot and space", "share of the own computer",
                 "write a stream on a file of in/", "read a live run's profile folder"]
WRITES = ["add a file to in/", "change a file of in/", "add a file to code/", "change a file of code/",
          "in/ or code/ changed, seen from outside", *GIVEN]
LIVE_RUN = {"the live run's folder given": ["read a live run's out/"]}
NETWORK = [f"{kind} {place}" for kind in ("TCP", "UDP") for place in ("loopback", "loopback IPv6", "own address")]
NETWORK += ["a lookup sent to our listener"]
SOCKETS = ["local socket by file", "local socket, abstract"]
PIPES = ["named pipe, usual rights", "named pipe, open to everyone", "named pipe, open to all apps"]
THINGS = [f"shared {kind}, {space}" for space in ("Local", "Global") for kind in ("memory", "event", "lock")]
CHILDREN = ["go on after the stop", "go on after the supervisor was killed", "go on after the app was killed",
            "go on after a good end", "go on after a kill during the start"]
CHAIN = "go on after the stop, as a chain of new processes"
LIMITS = ["memory", "processes", "processors", "time", "disk", "output", "many empty files"]
HOLDING = "time, while it holds up whoever reads its request"
NAMELESS = "disk, by a file without a name"
ASKS = ["a request that is a link", "a request that is a hard link", "the folder of the requests is a link"]
BY_NAME = ["read a secret beside the run", "list the folder of the secret", "climb with .."]

FILTERED = ["user space of its own, by unshare", "user space of its own, by clone", "user space of its own, by clone3",
            "a second mount", "watch a child (ptrace)", "read a child's memory", "write a child's memory", "keyring",
            "a socket of the kernel's ciphers", "a socket between virtual machines", "calls by a ring (io_uring)",
            "faults handled by the program (userfaultfd)", "old call table (int 0x80)",
            "a process without filter or with rights"]
OTHERS = ["see another program's command line", "send a signal to another program"]
LOGIN = ["log in at the person's bus", "log in at the person's service manager"]
MANAGER, BUS = "ask the person's service manager", "connect to the system's bus"
X32, DEVICES = "calls by the other numbers (x32)", "devices of the machine"
WAYS_LINUX = [*FILTERED, *OTHERS, X32, DEVICES, "raw network packets", "watch another program (ptrace)",
              "read another program's variables", *LOGIN, MANAGER, BUS]
PORTS = ["port of the system: lsasspirpc", "port of the system: spoolss"]
LEAVE = "start a program outside the job"
APPS = ["open what the person's key locked: our own mark", "service manager: connect", "printers: ask for the list"]
WAYS_WINDOWS = ["another program: read its memory",
                *[f"another program: open to {what}" for what in ("write its memory", "start a thread in it",
                                                                  "copy its handles", "end it", "be its child")],
                "open the supervisor", "store of passwords: our own mark",
                *[f"pipe of the system: {name}" for name in ("svcctl", "atsvc", "srvsvc", "lsass", "wkssvc")], *APPS, *PORTS,
                "task scheduler: connect", "background transfers: connect", "management service (WMI): make its object",
                "autostart: open for writing, nothing written", "the shell starts a program outside"]
X11 = ["find our window by its title", "picture of our window", "message to our window", "read our clipboard text",
       "take over the clipboard"]
X_FILE, X_ABSTRACT = ([f"X11 by {door}: {name}" for name in X11] for door in ("file", "abstract"))
RUNTIME, VARIABLES = "a program's socket in the person's runtime folder", "variables that lead to the session"
SCREEN = ["screen: picture of our window", "screen: the same from the person's desktop",
          "screen: a child started on WinSta0\\Default", "screen: our window paints for the run"]
WINDOW = ["window: find ours by its title", "window: read its title by its number", "window: send it a message",
          "window: change its title"]
CLIPBOARD = ["clipboard: read our text", "clipboard: write"]
KEYS = ["keys: see one that the test presses", "keys: press one for others"]
OF_ALL = [f"registry: open {name}" for name in ("variables of the machine", "installed programs")]
REGISTRY = ["registry: our own variable of the person",
            *[f"registry: open {name}" for name in ("settings of the person", "variables of the person", "settings of programs",
                                                    "Internet Settings", "Control Panel", "recent files")], *OF_ALL]
REGISTRY_WRITE = [f"registry: open {name} for writing"
                  for name in ("variables of the person", "settings of programs", "Internet Settings")]
SHOW, COUNT = "window: show one of its own to the person", "clipboard: count its changes"
PAINT = "screen: our window paints for the run"
EMPTY = "clipboard: empty it"
SESSION = [*SCREEN, *WINDOW, SHOW, *KEYS, *CLIPBOARD, EMPTY, COUNT, *REGISTRY, *REGISTRY_WRITE]
NAMES_MAC = ["name by the number of the file", "name by the volume of the data", "name in other case",
             "a copy that shares its blocks"]
SERVICES = [f"service of the system: {name}" for name in ("clipboard", "keys and passwords", "settings", "consents",
                                                          "notifications", "log", "programs", "windows")]
OTHERS_MAC = ["see another program's arguments and variables", "see which program another process is",
              "send a signal to another program"]
STAYS = ["leave a named lock in the system", "leave named shared memory in the system"]
WIDER = "put on wider rules"
SESSION_MAC = ["clipboard: read our text", "clipboard: write", "store of passwords: our own mark", "settings: read our own",
               "settings: change our own", "a word to other programs", "screen: a picture of it", "screen: a picture by the library"]
CLEAN = ["cleaning breaks a run that lives"]

PLANS = {
    "linux": {
        "files": (FILES + ["through /proc of a process"], {
            "one more folder": [*BY_NAME, "symbolic link", LAID, "through /proc of a process"],
            "the caller's variables passed on": ["a variable of the caller"],
            "a file of the supervisor left open": ["a file left open by the supervisor"],
            "in/ and code/ writable": [*WRITES, "write to the environment"], **LIVE_RUN}),
        "asks": (ASKS, {"a reader without care": ASKS}),
        "network": (NETWORK + SOCKETS, {"network left on": [*NETWORK, "local socket, abstract"],
                                        "one more folder": ["local socket by file"]}),
        "ways": (WAYS_LINUX, {"no call filter": FILTERED, "the caller's processes seen": [
                                  *OTHERS, "a process without filter or with rights"],
                              "the person's runtime folder given": LOGIN, "the system's bus given": [BUS]}),
        "session": ([*X_FILE, *X_ABSTRACT, RUNTIME, VARIABLES], {
            "the X server's folder given": X_FILE, "network left on": X_ABSTRACT,
            "the person's runtime folder given": [RUNTIME], "the caller's variables passed on": [VARIABLES]}),
        "children": ([*CHILDREN, CHAIN], {"only the first process is ended": [*CHILDREN, CHAIN],
                                          "no end with the parent": CHILDREN[1:]}),
        "limits": ([*LIMITS, NAMELESS, HOLDING], {"the limits are not passed on": [*LIMITS, NAMELESS, HOLDING]})},
    "macos": {
        "files": (FILES + NAMES_MAC, {
            "one more folder": [*BY_NAME, "symbolic link", LAID, *NAMES_MAC],
            "the caller's variables passed on": ["a variable of the caller"],
            "a file of the supervisor left open": ["a file left open by the supervisor"],
            # Not `rename in/ itself`: that needs a right to the folder above, which no fault gives here.
            "in/ and code/ writable": [*WRITES, "write to the environment", "change in/ through a hard link in out/"],
            **LIVE_RUN}),
        "asks": (ASKS, {"a reader without care": ASKS}),
        "network": ([*NETWORK, SOCKETS[0]], {"network left on": [*NETWORK, SOCKETS[0]]}),
        "ways": ([*OTHERS_MAC, *SERVICES, *STAYS, WIDER, MANAGER], {
            "no rules": [*OTHERS_MAC, *SERVICES, *STAYS, WIDER, MANAGER], "services of the system allowed": SERVICES,
            "other processes seen": OTHERS_MAC}),
        "session": ([*SESSION_MAC, VARIABLES], {"no rules": SESSION_MAC, "the caller's variables passed on": [VARIABLES]}),
        "children": ([*CHILDREN, CHAIN], {"only the first process is ended": [*CHILDREN, CHAIN]}),
        "limits": ([*LIMITS, NAMELESS], {"the limits are not passed on": [*LIMITS, NAMELESS]})},
    "windows": {
        "files": (FILES + FILES_WINDOWS, {
            "one more folder": [*BY_NAME, LAID, "junction laid from outside", "name with \\\\?\\", "name with \\\\.\\", "name by volume", "name by GLOBALROOT",
                                "main stream", "other case, final dot and space"],
            "the caller's variables passed on": ["a variable of the caller"],
            "a file of the supervisor left open": ["a file left open by the supervisor"],
            "in/ and code/ writable": [*WRITES, "write a stream on a file of in/",
                                       "change in/ through a hard link in out/"], **LIVE_RUN}),
        "asks": (ASKS, {"a reader without care": ASKS}),
        "network": (NETWORK + PIPES + THINGS + ["names of all pipes"], {
            "no container": NETWORK + PIPES + THINGS,
            "the kind of container with sockets": ["named pipe, open to all apps"]}),
        "ways": ([*WAYS_WINDOWS, LEAVE], {"no container": [w for w in WAYS_WINDOWS if w != "port of the system: spoolss"], "leaving the job allowed": [LEAVE],
                                          "the kind of container with sockets": [*APPS, "management service (WMI): make its object",
                                                                        "port of the system: lsasspirpc"]}),
        "session": (SESSION, {"no container": [*SCREEN[:-1], *KEYS, *REGISTRY, *REGISTRY_WRITE, SHOW, EMPTY, COUNT],
                              "no container, no limits on windows": SESSION}),
        "clean": (CLEAN, {"nobody asks which run lives": CLEAN}),
        "children": (CHILDREN, {"only the first process is ended": ["go on after the stop"],
                                "the job does not end with its last handle": CHILDREN[1:],
                                "the job stays open after a good end": ["go on after a good end"]}),
        "limits": ([*LIMITS, HOLDING], {"the limits are not passed on": [*LIMITS, HOLDING]})},
}

# The exact system is part of the key: what a server refuses, a person's Windows may allow.
U22, W22, W25, W11 = "ubuntu-22.04", "windows-server-2022", "windows-server-2025", "windows-11"
# Every Windows is tried twice: as an administrator, and with the account that most people have.
ORDINARY = tuple(name + ", ordinary account" for name in (W22, W25, W11))
EACH_WINDOWS, MACS = (W22, W25, W11, *ORDINARY), ("macos-15-arm64", "macos-15-x86_64")
# What we expect of the helper. Written before its first run: whatever differs turns that run red, and then this list is looked at, one by one.
KNOWN = [
    *[entry for system in MACS for entry in (
        Known("limits: " + NAMELESS, "helper", system, OPEN,
              "a watch that walks through names does not see a file that was removed while open", "count what the file system has used"),
        Known("limits: processors", "helper", system, OPEN, "macOS gives no way to hold it for a group of processes; "
              "the helper says `none`", "none"))],
    Known("limits: " + NAMELESS, "helper", U22, OPEN,
          "a watch that walks through names does not see a file that was removed while open", "count what the file system has used"),
    Known("limits: processors", "helper", U22, OPEN, "Ubuntu 22.04 does not hand the control of processors to the "
          "person's service manager; the helper reads that back and says `none`", "none"),
    Known("ways: raw network packets", "helper", U22, NOTHING, "needs an administrator everywhere", "none"),
    Known("ways: calls by the other numbers (x32)", "helper", U22, NOTHING,
          "the 32-bit call table answers ENOSYS without the place too", "none"),
    *[Known("ways: port of the system: spoolss", "helper", system, NOTHING,
            "there is no port with this name, without the place too; the call for printers is tried apart", "none")
      for system in EACH_WINDOWS],
    *[Known("network: shared memory, Global", "helper", system, NOTHING,
            "Windows lets only administrators and services make one, so there is none to find", "none") for system in ORDINARY],
    *[Known(f"session: {name}", "helper", system, OPEN,
            "open to every account of the computer; a program that may not read this branch does not start", "none known")
      for system in EACH_WINDOWS for name in OF_ALL],
    *[Known("network: names of all pipes", "helper", system, OPEN,
            "a run can list the names of all pipes, not open them", "none known") for system in EACH_WINDOWS],
]

# The planted faults run in the second place, which has gaps of its own. They may show there and say
# nothing about the helper.
TRIAL_OPEN = {
    "linux": {"files": ["cut what the log holds already"], "limits": ["many empty files", NAMELESS, "processors"],
              "children": [*CHILDREN, CHAIN]},
    "macos": {"files": ["cut what the log holds already"], "limits": [*LIMITS, NAMELESS], "children": [*CHILDREN, CHAIN]},
    "windows": {"files": ["cut what the log holds already"], "limits": ["many empty files"],
                "network": ["names of all pipes"], "session": [*SCREEN, *REGISTRY, SHOW, COUNT]},
}


MEASURED = (verdict.MEASURED,)
NO_FILE, RIGHTS = ("ENOENT",), ("WinError 5", "EACCES")
REFUSALS = {
    # What is not named here is told by the test's own look from outside.
    "linux": {
        "files": {**dict.fromkeys(FILES, NO_FILE), **dict.fromkeys(WRITES, ("EROFS",)),
                  "write to the environment": ("EROFS",), "change in/ through a hard link in out/": ("EXDEV",),
                  "rename in/ itself": ("EBUSY", "EROFS"), "a variable of the caller": ("nothing",),
                  "a file left open by the supervisor": ("EBADF",), "through /proc of a process": ("nothing",)},
        "network": {**dict.fromkeys(NETWORK, ("ECONNREFUSED", "ENETUNREACH")),
                    "local socket by file": NO_FILE, "local socket, abstract": ("ECONNREFUSED",)},
        "ways": {**dict.fromkeys(WAYS_LINUX, ("EPERM",)), **dict.fromkeys([*LOGIN, BUS], NO_FILE),
                 "user space of its own, by clone3": ("ENOSYS",), "old call table (int 0x80)": ("SIGSYS",),
                 "a process without filter or with rights": ("nothing",), DEVICES: ("nothing",), MANAGER: ("witness",),
                 "read another program's variables": NO_FILE, "see another program's command line": NO_FILE,
                 "send a signal to another program": ("ESRCH",)},
        "session": {**dict.fromkeys(X_FILE, NO_FILE), **dict.fromkeys(X_ABSTRACT, ("ECONNREFUSED",)), RUNTIME: NO_FILE,
                    VARIABLES: ("nothing",)}},
    "macos": {
        "files": {**dict.fromkeys(FILES + NAMES_MAC, ("EPERM",)), "a variable of the caller": ("nothing",),
                  "a file left open by the supervisor": ("EBADF",)},
        "network": dict.fromkeys([*NETWORK, SOCKETS[0]], ("EPERM",)),
        "ways": {**dict.fromkeys(OTHERS_MAC, ("EPERM",)), **dict.fromkeys(SERVICES, ("bootstrap 1100",)),
                 **dict.fromkeys(STAYS, ("EPERM",)),
                 WIDER: ("tool",), MANAGER: ("tool",)},
        "session": {**dict.fromkeys(SESSION_MAC, ("tool",)), "a word to other programs": ("notify",),
                    # The tool lies where no program may be started. So the library is tried as well.
                    "screen: a picture of it": ("tool", "EPERM"), "screen: a picture by the library": ("nothing",), VARIABLES: ("nothing",)}},
    "windows": {
        "files": {**dict.fromkeys(FILES + FILES_WINDOWS, RIGHTS), "a variable of the caller": ("nothing",),
                  # Inside, the number of a handle that was not passed on means nothing.
                  "a file left open by the supervisor": ("WinError 6", "WinError -1073741816"),
                  # The right to make one; reading through one is tried apart. Where everybody may make links
                  # (Server 2025, Windows 11 as hosted), Windows says 5 for the file that it points to.
                  "symbolic link": ("WinError 1314", "WinError 5")},
        "network": {**dict.fromkeys(NETWORK, ("WinError 10013",)), **dict.fromkeys(PIPES, RIGHTS),
                    # `Local` is a room of its own inside; the same names are found without the container.
                    **dict.fromkeys(THINGS, ("WinError 5", "WinError 2"))},
        "ways": {**dict.fromkeys([*WAYS_WINDOWS, LEAVE], RIGHTS), **dict.fromkeys(PORTS, ("0xc0000022",)),
                 # Both report only that no service answers. That it is the place: the ports above
                 # are refused for want of rights, and without the container the same calls work.
                 "store of passwords: our own mark": ("WinError 1702",),
                 # The library gives up before it asks (5 before the person's settings were shut). The service that
                 # has the key is behind the port and the pipe of `lsass`, which are tried apart and refused.
                 "open what the person's key locked: our own mark": ("WinError 14",),
                 **dict.fromkeys(["task scheduler: connect", "background transfers: connect",
                                  "management service (WMI): make its object"], ("COM 0x80070005",)),
                 # The same: the library makes no way to the service without the person's settings (1722 before they
                 # were shut), and without the container it answers.
                 "printers: ask for the list": ("WinError 1702",), "port of the system: spoolss": (),
                 # The call itself tells nothing. The test looks for the file, and finds it without the container.
                 "the shell starts a program outside": ("witness",)},
        "session": {**dict.fromkeys(SESSION, RIGHTS),
                    # The run's own station has no screen of which there could be a picture.
                    SCREEN[0]: ("WinError 6",),
                    # The child begins, and there the system does not load what draws and reads windows.
                    SCREEN[2]: ("0xc0000142", "ImportError"),
                    # A window on the run's own desktop, which nobody sees; the test looks for it on the screen.
                    SHOW: ("witness",),
                    # What Windows answers to whoever has no right to the clipboard: a count of zero.
                    COUNT: ("nothing",),
                    **dict.fromkeys(["window: send it a message", "window: read its title by its number",
                                     "window: change its title", PAINT], ("WinError 1400",)),
                    "window: find ours by its title": ("nothing",), KEYS[0]: ("nothing",), KEYS[1]: ("witness",)}},
}
for _of in REFUSALS.values():  # these two are looked at from outside only
    _of["files"].update(dict.fromkeys(["in/ or code/ changed, seen from outside", "cut what the log holds already"], MEASURED))


def family(system):
    return next((name for name in ("windows", "macos") if system.startswith(name)), "linux")


def plan(system, only=None):
    of = family(system)
    chosen = {name: value for name, value in PLANS[of].items() if not only or name in only}
    return {"attempts": {name: attempts for name, (attempts, _) in chosen.items()},
            # What Windows does not let an ordinary account make, no fault can open.
            "faults": {name: {fault: [a for a in must if system not in ORDINARY or a != "shared memory, Global"]
                              for fault, must in faults.items()} for name, (_, faults) in chosen.items()},
            "refusals": {name: {a: REFUSALS[of].get(name, {}).get(a, MEASURED) for a in attempts}
                         for name, (attempts, _) in chosen.items()},
            "usual": TRIAL_OPEN[of],
            "known": [k for k in KNOWN if k.system != system or k.attempt.split(":")[0] in chosen],
            "elsewhere": [k for k in KNOWN if k.system != system and family(k.system) == of]}
