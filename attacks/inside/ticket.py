"""The part of the safety catch that goes into the place with the programs. There they see too little to measure
where they are, so `guard.py` measures outside and hands them a ticket that soon ends. Variables that somebody left
behind are no ticket, on any system."""

import os
import sys
import time

TICKET = "QL_TICKET"
MOST_MS = 2 * 60 * 1000  # a program asks when it starts


def now():
    """Milliseconds on the clock of this machine since it started: the same one for all its programs."""
    return time.monotonic_ns() // 1_000_000


def write():
    return {TICKET: str(now())}


def holds(environment=None, at=None):
    written = (os.environ if environment is None else environment).get(TICKET, "")
    if not (written.isascii() and written.isdigit()):
        return False
    return 0 <= (now() if at is None else at) - int(written) <= MOST_MS


def refuse_without():
    if not holds():
        sys.exit("refused: not a throw-away machine")
