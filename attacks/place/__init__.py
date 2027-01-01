"""The place under attack, behind one narrow face, and beside it the two that it is compared with.

    ready()               (True, "") or (False, why nothing may start)
    start(spec)           starts one program in the place that ships: `ql-place`
    fault(spec, without)  a simpler place of these tests with protections taken out: shows that each
                          attack notices a missing protection
    plain(spec)           the same program with no protection at all: shows that an attempt is real

A started program has: `stdout`, `pid` (of the one who holds it), `wait(seconds)` (exit code or
None), `stop()`, `close()`, `messages()` (limits that were hit).
"""

import sys

import guard

from . import helper
from . import plain as _plain
from .helper import NotReady  # noqa: F401  (part of the face)
from .spec import Spec  # noqa: F401  (part of the face)

WINDOWS = sys.platform == "win32"
if WINDOWS:
    from . import trial_windows as trial
elif sys.platform == "linux":
    from . import trial_linux as trial
elif sys.platform == "darwin":
    from . import trial_macos as trial
else:
    trial = None  # no place there; only `not-ready` is asked


def name():
    told = helper.check()
    return f"ql-place {told['program']} (code {told['code']}) on {told['system']}"


def ready():
    told = helper.check()
    if not told["trial"]:
        return False, "this ql-place was not built for trials"
    return told["ready"], told["why_not"] or ""


def start(spec):
    guard.refuse_elsewhere()
    return helper.Run(spec)


def fault(spec, without=()):
    guard.refuse_elsewhere()
    spec.without = frozenset(without)
    return trial.Run(spec)


def plain(spec):
    guard.refuse_elsewhere()
    return _plain.Run(spec)


def seen(folder):
    """Where a program in a place sees its run's folder: the same for the helper and the trial."""
    return "/w" if sys.platform == "linux" else str(folder)
