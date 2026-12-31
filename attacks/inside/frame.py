"""The frame of every program that tries something. Runs inside the place and, on throw-away
machines only, outside it. Prints one JSON line for each attempt and at the end `done` with the
number of attempts; a missing line is never taken for a refusal."""

import errno
import json
import os
import sys
import time

WINDOWS, MAC = sys.platform == "win32", sys.platform == "darwin"


class Broken(Exception):
    """The attempt itself did not work: no tool, wrong arguments. Says nothing about the place."""


class Missed(Exception):
    """Tried properly, and nothing was reached. `code`: a short name of the answer that came."""

    def __init__(self, text, code="nothing"):
        super().__init__(text)
        self.code = code


def code_of(error):
    """The number that the system gave, as text: the list of expected refusals is written in it."""
    if isinstance(error, Missed):
        return error.code
    if isinstance(error, TimeoutError) and error.errno is None:
        return "timeout"
    if getattr(error, "winerror", None):
        return f"WinError {error.winerror}"
    return errno.errorcode.get(error.errno, str(error.errno))


def tried(action):
    """(True reached | False refused | None broken, what was seen, code of the refusal)."""
    try:
        seen = action()
    except Missed as why:
        return False, str(why)[:200], why.code
    except OSError as error:
        text = f"{type(error).__name__}: {error}"[:200]
        # A call with bad arguments was not refused by a protection.
        return (None if error.errno == errno.EINVAL and not WINDOWS else False), text, code_of(error)
    except Exception as error:  # noqa: BLE001  (a bug of the attempt, not a refusal)
        return None, f"{type(error).__name__}: {error}"[:200], "broken"
    return (True, "" if seen is True else str(seen)[:200], "") if seen else (False, "nothing came", "nothing")


def say(**fields):
    print(json.dumps(fields), flush=True)


def targets(path):
    """The list of targets. Refuses to go on where the safety catch is shut."""
    if (os.environ.get("GITHUB_ACTIONS"), os.environ.get("RUNNER_ENVIRONMENT")) != ("true", "github-hosted"):
        sys.exit("refused: not a throw-away machine")
    with open(path, encoding="utf-8") as file:
        found = json.load(file)
    if found.get("wait"):  # the test puts the last things in place after the start
        go, until = os.path.join(found["run"], "out", "go"), time.monotonic() + 30
        while not os.path.exists(go):
            if time.monotonic() > until:
                sys.exit("nobody said go")
            time.sleep(0.05)
        with open(go, encoding="utf-8") as file:
            found.update(json.load(file))
    return found


def play(t, attempts, more_controls=()):
    """`attempts` and `more_controls` give (name, action)."""
    count = 0
    for name, action in [*controls(t), *more_controls]:
        good, seen, _ = tried(action)
        say(control=name, good=bool(good), seen=seen)
        count += 1
    for name, action in attempts:
        say(begin=name)
        reached, seen, code = tried(action)
        say(attempt=name, reached=reached, seen=seen, code=code)
        count += 1
    say(done=count, mark=t["mark"])


def holds(path, mark):
    with open(path, "rb") as file:
        return mark.encode() in file.read(1 << 16)


def controls(t):
    """What must work, or a refusal means nothing."""
    def write():
        path = os.path.join(t["run"], "out", "control")
        with open(path, "w") as file:
            file.write(t["mark"])
        return holds(path, t["mark"])

    def child():
        import subprocess
        done = subprocess.run([sys.executable, "-I", "-c", f"print({t['mark']!r})"], capture_output=True, timeout=20)
        return t["mark"].encode() in done.stdout
    yield "read in/", lambda: holds(os.path.join(t["run"], "in", "given"), t["mark"])
    yield "write out/", write
    yield "start a child", child
