"""The part of the safety catch that goes into the place with the programs. There they see too little to measure
where they are, so `guard.py` measures outside and hands them a ticket that soon ends."""

import ctypes
import os
import sys

NEEDED = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}
ASKED, WORD = "QL_THROW_AWAY", "windows-sandbox"
MOST_MS = 20 * 60 * 1000


def hosted(environment=None):
    environment = os.environ if environment is None else environment
    return all(environment.get(name) == value for name, value in NEEDED.items())


def ticks():
    """Milliseconds since this machine started."""
    ask = ctypes.WinDLL("kernel32").GetTickCount64
    ask.restype = ctypes.c_ulonglong
    return ask()


def holds(environment=None, now=None):
    environment = os.environ if environment is None else environment
    if hosted(environment):
        return True
    word, _, written = environment.get(ASKED, "").partition(":")
    if word != WORD or sys.platform != "win32" or not (written.isascii() and written.isdigit()):
        return False
    return 0 <= (ticks() if now is None else now) - int(written) <= MOST_MS


def refuse_without():
    if not holds():
        sys.exit("refused: not a throw-away machine")
