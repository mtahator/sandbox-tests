"""The safety catch: attacks run only on throw-away machines. There are two kinds: a machine hosted by GitHub, and
the inside of Windows Sandbox, which is deleted when it is closed. Anything else is refused, and so is any doubt.

    python -B guard.py      says what it sees; exit code 77 only on a throw-away machine
"""

import hashlib
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "inside"))
import ticket  # noqa: E402

NEEDED = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}

# Windows Sandbox. The word alone opens nothing: every fact below is measured, and all must hold.
ASKED, WORD = "QL_THROW_AWAY", "windows-sandbox"
PROGRAMS, RESULTS = Path("C:/ql-programs"), Path("C:/ql-results")  # the only two folders shared with the outside
OUTSIDE = PROGRAMS / "outside.json"  # written by the computer that opens the sandbox: a hash of its own name
ACCOUNT = Path("C:/Users/WDAGUtilityAccount")  # the sandbox's own account; elsewhere it exists, but has no folder
VIRTUAL = ("Microsoft Corporation", "Virtual Machine")


def hashed(name):
    return hashlib.sha256(name.strip().lower().encode()).hexdigest()


def same_computer(text, name):
    """False only when the note can be read, holds a proper hash, and it is that of another name."""
    try:
        outside = json.loads(text)["computer"]
    except (ValueError, KeyError, TypeError):
        return True
    proper = isinstance(outside, str) and len(outside) == 64 and not set(outside) - set("0123456789abcdef")
    return not proper or not name or outside == hashed(name)


def maker():
    """Who made this machine, as its firmware says."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as key:
        return tuple(winreg.QueryValueEx(key, name)[0] for name in ("SystemManufacturer", "SystemProductName"))


def no_way_out():
    """No route to any other machine. Connecting a datagram socket sends nothing."""
    for family, address in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as link:
                link.connect((address, 9))
                return False
        except OSError as error:
            if getattr(error, "winerror", None) not in (10047, 10051, 10065):  # no such kind, network, host
                raise
    return True


def cannot_write(folder):
    trial = folder / f"trial-{os.getpid()}"
    try:
        trial.write_text("")
    except PermissionError:  # any other error, a full disk say, tells nothing
        return folder.is_dir()
    trial.unlink()
    return False


FACTS = {
    "the firmware is that of a virtual machine": lambda: maker() == VIRTUAL,
    "the sandbox's own account has its folder": ACCOUNT.is_dir,
    "no way to any other machine": no_way_out,
    "the programs are shared and cannot be changed": lambda: cannot_write(PROGRAMS),
    "the folder for results is there": RESULTS.is_dir,
    "it is not the computer that opened the sandbox": lambda: not same_computer(
        OUTSIDE.read_text(encoding="utf-8-sig"), socket.gethostname()),
}


def measure(facts=None):
    """{fact: True | False}. What cannot be measured does not hold."""
    found = {}
    for name, ask in (FACTS if facts is None else facts).items():
        try:
            found[name] = ask() is True
        except Exception:  # noqa: BLE001  (any doubt shuts the catch)
            found[name] = False
    return found


def in_sandbox(environment=None, facts=None):
    environment = os.environ if environment is None else environment
    if environment.get(ASKED) != WORD or sys.platform != "win32":
        return False
    found = measure(facts)
    return bool(found) and all(found.values())


def virtual():
    """The machine itself says that it is a virtual one. A computer on a desk never does, nor does a container or
    a second Linux on it."""
    try:
        if sys.platform == "win32":
            return maker() == VIRTUAL
        if sys.platform == "linux":
            about = Path("/sys/class/dmi/id")
            return tuple((about / name).read_text().strip() for name in ("sys_vendor", "product_name")) == VIRTUAL
        said = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.hv_vmm_present"], capture_output=True, text=True, timeout=10)
        return said.stdout.strip() == "1"
    except (OSError, subprocess.SubprocessError):
        return False


def on_github(environment=None, is_virtual=virtual):
    """The variables alone are quickly left behind somewhere; the machine must be a virtual one too."""
    environment = os.environ if environment is None else environment
    return all(environment.get(name) == value for name, value in NEEDED.items()) and is_virtual() is True


def passed_on():
    """What a program inside a place is given."""
    return ticket.write() if on_github() or in_sandbox() else {}


def refuse_elsewhere():
    if not on_github() and not in_sandbox():
        sys.exit("refused: this program runs only on a throw-away machine")


if __name__ == "__main__":
    print("hosted by GitHub:", on_github())
    if sys.platform == "win32":
        for its_name, holds in measure().items():
            print(f"{'yes' if holds else 'NO '}  {its_name}")
    refuse_elsewhere()
    print("a throw-away machine", *sys.argv[1:], flush=True)
    sys.exit(77)  # not 0: that one comes too easily
