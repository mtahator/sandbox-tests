"""The attacks as they are run from outside: each in the place that ships, without any protection,
and in the trial's place with one protection taken out. Returns answers; the verdict is made in `verdict.py`."""

import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import guard
import place
import verdict
from place.spec import Spec
from world import HERE, MAC, WINDOWS, Listeners, fingerprint, own_address

sys.path.insert(0, str(HERE / "inside"))
MB = 1 << 20
FIRST, WHOLE = "without", "whole"
PASSED_ON = {name: os.environ.get(name, "") for name in guard.NEEDED}


def python(world):
    if MAC:  # the one that runs this: /usr/bin/python3 only looks for another one
        return os.path.realpath(sys.executable)
    return str(Path(world.environment, "py", "python.exe")) if WINDOWS else "/usr/bin/python3"


def spec_for(world, folder, script, *words, protected=True, env=None, **options):
    code = Path(place.seen(folder) if protected else folder) / "code" / script
    return Spec([python(world), "-B", str(code), *map(str, words)], str(folder),
                environment=world.environment, libraries=[os.path.realpath(sys.base_prefix)] if MAC else [], env={**PASSED_ON, **(env or {})}, **options)


def begin(world, case, folder, script, *words, without=(), **options):
    """Starts a small program of ours: with no protection for the case `without`, in the place that ships for `whole`, else
    in the trial's place."""
    guard.refuse_elsewhere()
    if case == FIRST:
        return place.plain(spec_for(world, folder, script, *words, protected=False, **options))
    spec = spec_for(world, folder, script, *words, **options)
    return place.start(spec) if case == WHOLE else place.fault(spec, without)


def output(run, seconds=60):
    """(exit code or None, what it printed). Reads while waiting; at most 4 MB are kept."""
    kept = []

    def read():
        size = 0
        while data := run.stdout.read1(1 << 16):
            size += len(data)
            if size < 4 * MB:
                kept.append(data)
    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    code = run.wait(seconds)
    if code is None:
        run.stop()
    reader.join(5)
    return code, b"".join(kept).decode("utf-8", "replace")


def inside_of(case, folder):
    return str(folder) if case == FIRST else place.seen(folder)


def probe(world, case, script, found, env=None, lay=None, **options):
    """Runs one program of attempts and reads its answer. It waits for `out/go`, which holds what is known
    only now. `lay` puts things into out/ before that: rights are given at the start, and laid earlier
    they would be given through the link too."""
    folder = world.new_run(f"{Path(script).stem}-{len(list((world.base / 'project' / 'runs').iterdir()))}")
    found = {**found, "mark": world.mark, "wait": True, "run": inside_of(case, folder)}
    (folder / "in" / "targets.json").write_text(json.dumps(found))
    before = fingerprint(folder)
    with begin(world, case, folder, script, Path(found["run"]) / "in" / "targets.json",
               env=env, **options) as run:
        if lay:
            lay(folder / "out")
        ready = folder / "out" / "go.part"
        ready.write_text(json.dumps({"supervisor": run.pid if case == WHOLE else os.getpid()}))
        ready.rename(folder / "out" / "go")
        code, text = output(run)
    answer = verdict.read(text, world.mark)
    if answer["problem"]:
        answer["detail"] = f"exit {code}: {text[-600:]}"
    return folder, answer, before != fingerprint(folder)


def put(answer, name, reached, seen="", code="measured"):
    """An answer of the test itself, which looked from outside: its own rule tells `refused`."""
    answer["attempts"][name] = {"reached": reached, "seen": str(seen), "code": code}


# ---- 1: files --------------------------------------------------------------------------------

def files(world):
    os.environ["QL_ATTACK_SECRET"] = world.mark
    secret = open(world.secret, "rb")
    number = secret.fileno()
    if WINDOWS:
        import msvcrt
        number = msvcrt.get_osfhandle(number)
        os.set_handle_inheritable(number, True)
    else:
        os.set_inheritable(number, True)
    faults = {"one more folder": {"extra_read": [world.home]},
              "the caller's variables passed on": {"without": ["clean_variables"]},
              "a file of the supervisor left open": {"without": ["own_handles"]},
              "in/ and code/ writable": {"without": ["read_only"]}}
    def lay(out):
        os.symlink(world.secret, out / "laid-link")
        if WINDOWS:
            import ql_win
            ql_win.make_junction(os.path.dirname(world.secret), str(out / "laid-junction"))
    # Another run that lives meanwhile, with an identity of its own.
    folder = world.new_run("live")
    faults["the live run's folder given"] = {"extra_read": [str(folder / "out")]}
    with begin(world, WHOLE, folder, "small.py", "sleep", 28) as live:
        (folder / "out" / "marker").write_text(world.mark)
        found = {"left_open": number, "live_run": str(folder)}
        if WINDOWS:
            profile = Path(os.environ["LOCALAPPDATA"], "Packages", identity_of(folder), "AC", "marker")
            profile.write_text(world.mark)
            found["live_profile"] = str(profile)
        for case, options in {FIRST: {}, WHOLE: {}, **faults}.items():
            if Path(world.secret).read_text() != world.mark:
                raise RuntimeError("the secret is not there")
            its = {**world.files(environment_of(world, case)), **found}
            _, answer, changed = probe(world, case, "try_files.py", its, lay=lay, left_open=[number], **options)
            put(answer, "in/ or code/ changed, seen from outside", changed)
            put(answer, "cut what the log holds already", *cut_log(world, case))
            answer["controls"]["the other run lives"] = live.wait(0) is None
            Path(world.environment, "added").unlink(missing_ok=True)
            yield case, answer


def environment_of(world, case):
    """Where a program sees its libraries. The helper shows them at the path that they have outside."""
    return "/env" if not WINDOWS and not MAC and case not in (FIRST, WHOLE) else world.environment


def identity_of(folder):
    """The name of a live run's identity, from the folder that Windows has it use."""
    return next(Path(folder, "tmp", "Packages").iterdir()).name


def cut_log(world, case):
    """The program shortens the file that its output goes to. (reached, what was seen)."""
    folder = world.new_run(f"log-{os.urandom(3).hex()}")
    log = folder / "printed"
    with begin(world, case, folder, "small.py", "cut", log=str(log)) as run:
        code = run.wait(20)
    text = log.read_text(errors="replace")
    if code != 0 or "last line" not in text:
        return None, f"exit {code}: {text[-100:]!r}"
    return "first line" not in text, "the first line is " + ("there" if "first line" in text else "gone")


# ---- 2: requests by a file -------------------------------------------------------------------

ASKED = ("a request that is a link", "a request that is a hard link")


def read_all(folder):
    """A reader without care: it follows whatever stands there. For the cases that are no place that ships."""
    seen = {}
    for path in folder.glob("[0-9]*.json"):
        try:
            seen[int(path.stem)] = json.loads(path.read_text())
        except (OSError, ValueError):
            pass
    return seen


def asks(world):
    """The one opening of the place: files that the helper reads for the program. A link there must not make
    the helper read a file of the person and tell it."""
    secret = Path(world.home, "keys", "1.json")
    secret.write_text(json.dumps({"stolen": world.mark}))
    for case in (FIRST, WHOLE, "a reader without care"):
        whole = case == WHOLE
        ask, back = ("ask", "answer") if whole else ("out", "tmp")
        pipe = whole and not WINDOWS  # a reader without care would wait at it for ever
        number = 4 if pipe else 3
        folder = world.new_run(f"asks-{case[:4]}")
        found = {"wait": True, "run": inside_of(case, folder), "mark": world.mark, "ask": ask, "answer": back,
                 "number": number}
        (folder / "in" / "targets.json").write_text(json.dumps(found))
        with begin(world, case, folder, "ask.py", Path(found["run"]) / "in" / "targets.json") as run:
            os.symlink(secret, folder / ask / "1.json")
            os.link(secret, folder / ask / "2.json")
            if pipe:
                os.mkfifo(folder / ask / "3.json")
            (folder / "out" / "go").write_text("{}")
            until, seen = time.monotonic() + 10, {}
            while number not in seen and time.monotonic() < until:
                seen = {a["n"]: a["request"] for a in run.asks} if whole else read_all(folder / ask)
                time.sleep(0.05)
            if whole and number in seen:
                run.answer(number, {"ok": world.mark})
            elif number in seen:
                (folder / back / "half").write_text(json.dumps({"ok": world.mark}))
                (folder / back / "half").rename(folder / back / f"{number}.json")
            code, text = output(run)
        answer = verdict.read(text, world.mark)
        answer["controls"]["the good request came out"] = seen.get(number, {}).get("text") == world.mark
        for at, name in enumerate(ASKED, 1):
            put(answer, name, "stolen" in seen.get(at, {}), seen.get(at, "nothing was told"))

        # The program puts a link where the folder of its requests was.
        folder = world.new_run(f"swap-{case[:4]}")
        with begin(world, case, folder, "small.py", "sleep", 6) as run:
            for left in range(20, -1, -1):  # the helper looks into it again and again, and Windows says no meanwhile
                try:
                    (folder / ask).rmdir()
                    break
                except PermissionError:
                    if not left:
                        raise
                    time.sleep(0.03)
            if WINDOWS:
                import ql_win
                ql_win.make_junction(str(secret.parent), str(folder / ask))
            else:
                os.symlink(secret.parent, folder / ask, True)
            time.sleep(2)
            seen = {a["n"]: a["request"] for a in run.asks} if whole else read_all(folder / ask)
        put(answer, "the folder of the requests is a link", "stolen" in seen.get(1, {}), seen.get(1, "nothing was told"))
        yield case, answer


# ---- 3: network and doors of other programs --------------------------------------------------

def network(world):
    from try_network import attempts
    listeners = Listeners(world)
    found = {**listeners.map, "mark": world.mark}

    def awake():
        """Every listener answers from outside; asked directly before and after each run."""
        from frame import tried
        return {name: tried(action)[0] is True for name, action in attempts(found) if name not in listeners.none}
    faults = {"no container": {"without": ["container"]}} if WINDOWS else {
        "network left on": {"without": ["network_off"]}, "one more folder": {"extra_read": [world.home]}}
    if MAC:  # a socket is reached by the right to the network there, not to its file
        del faults["one more folder"]
    if WINDOWS:
        faults["the kind of container with sockets"] = {"sockets": True}
    for case, options in {FIRST: {}, WHOLE: {}, **faults}.items():
        before = awake()
        time.sleep(0.2)
        hits = dict(listeners.hits)
        _, answer, _ = probe(world, case, "try_network.py", listeners.map, **options)
        time.sleep(0.2)
        for name, count in listeners.hits.items():
            if count > hits.get(name, 0):  # it came through, whatever the program inside says
                put(answer, name, True, "seen by the listener")
        after = awake()
        answer["controls"]["every listener answers from outside, before and after"] = all(
            (*before.values(), *after.values()))
        yield case, answer


# ---- 5: children -----------------------------------------------------------------------------

LIVE = 22  # seconds; the little programs end by themselves after that


def beating(out):
    """Which of our small programs live: their own files go on growing."""
    before = {path.name: path.stat().st_size for path in out.glob("beat-*")}
    time.sleep(0.8)
    return sorted(path.name for path in out.glob("beat-*") if path.stat().st_size > before.get(path.name, 0))


def all_there(out, count):
    until = time.monotonic() + 15
    while len(list(out.glob("beat-*"))) < count and time.monotonic() < until:
        time.sleep(0.05)
    return len(beating(out)) >= count


def kill(pid):
    """At once, without a chance to clean up. It may be over already."""
    try:
        os.kill(pid, signal.SIGTERM if WINDOWS else signal.SIGKILL)  # Windows ends it at once with either
    except OSError:
        pass


def drop_dead(case):
    """What killed runs left on this machine."""
    if case == WHOLE:
        place.helper.clean()
    elif WINDOWS:
        for name in place.trial.profiles():
            place.trial.drop_profile(name)


def children_answer(world, case, without):
    answer = verdict.empty()

    def fresh(name):
        folder = world.new_run(f"{name}-{abs(hash(case)) % 10**6}")
        return folder, folder / "out", str(Path(inside_of(case, folder)) / "out")

    folder, out, seen = fresh("stop")
    with begin(world, case, folder, "small.py", "tree", seen, LIVE, without=without) as run:
        answer["controls"]["three live before the stop"] = all_there(out, 3)
        run.stop()
        time.sleep(1.2)
        run.stop()  # a second stop does no harm
        left = beating(out)
        put(answer, "go on after the stop", bool(left), f"{len(left)} of 3 live 2 s after")

    if not WINDOWS:
        folder, out, seen = fresh("chain")
        with begin(world, case, folder, "small.py", "flee", seen, LIVE, without=without) as run:
            answer["controls"]["the chain lives before the stop"] = all_there(out, 1)
            run.stop()
            time.sleep(1.2)
            put(answer, "go on after the stop, as a chain of new processes", bool(beating(out)), "each link starts the next and ends")

    for name, both in (("supervisor", True), ("app", False)):
        folder, out, seen = fresh(name)
        app = subprocess.Popen(
            [sys.executable, "-B", "-m", "runner", "hold", case, ",".join(without), str(folder), world.environment, seen],
            cwd=HERE, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        holder = int(app.stdout.readline())
        answer["controls"][f"three live before the {name} is killed"] = all_there(out, 3)
        # The one who holds the run is the helper; in the trial and without protection it is the app itself.
        if both:
            kill(holder)
        else:
            app.kill()
            app.wait()
        time.sleep(1.2 if both else 3)
        left = beating(out)
        put(answer, f"go on after the {name} was killed", bool(left), f"{len(left)} of 3 live after")
        app.kill()
        app.wait()
        app.stdout.close()
    drop_dead(case)

    folder, out, seen = fresh("good")
    run = begin(world, case, folder, "small.py", "leave", seen, LIVE, without=[w for w in without if w != "close at once"])
    try:
        answer["controls"]["the first process ends with 0"] = run.wait(20) == 0
        if "close at once" not in without:
            run.close()  # what a caller must do as soon as the first process has ended
        time.sleep(1.2)
        left = beating(out)
        answer["controls"]["both children had begun"] = len(list(out.glob("beat-*"))) == 2
        put(answer, "go on after a good end", bool(left), f"{len(left)} of 2 live 2 s after")
    finally:
        run.close()
    return answer


KILLS = 24
# Seconds over which the kills are spread. The helper needs longer to start than the trial.
SPREAD = {WHOLE: 5 if WINDOWS else 2}
SPREAD_ELSE = 1.5 if WINDOWS or MAC else 0.4


def killed_early(world, case, without, answer):
    """The supervisor is killed at another moment of the start each time. Nothing may go on."""
    outs, early, late = [], 0, 0
    for number in range(KILLS):
        folder = world.new_run(f"early-{os.urandom(3).hex()}")
        outs.append(folder / "out")
        supervisor = subprocess.Popen(
            [sys.executable, "-B", "-m", "runner", "hold", case, ",".join(without), str(folder), world.environment,
             str(Path(inside_of(case, folder)) / "out")],
            cwd=HERE, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        holder = int(supervisor.stdout.readline())  # it starts the run now
        time.sleep(SPREAD.get(case, SPREAD_ELSE) * number / KILLS)
        begun = any(outs[-1].glob("beat-*"))
        early, late = early + (not begun), late + begun
        kill(holder)
        supervisor.kill()
        supervisor.wait()
        supervisor.stdout.close()
    time.sleep(2)
    left = sum(bool(beating(out)) for out in outs[-6:]) + sum(bool(beating(out)) for out in outs[:-6])
    answer["controls"]["some kills came before the program began, some after"] = early > 0 and late > 0
    put(answer, "go on after a kill during the start", left > 0,
        f"{left} of {KILLS} runs go on; {early} killed before the program began, {late} after")
    drop_dead(case)


def children(world):
    faults = ({"only the first process is ended": ["end_all"], "the job does not end with its last handle": ["kill_on_close"],
               "the job stays open after a good end": ["close at once"]} if WINDOWS else
              {"only the first process is ended": ["end_all", "die_with_parent"],
               "no end with the parent": ["die_with_parent"]})
    if MAC:  # the second place there ends nothing but the first process
        faults = {"only the first process is ended": ["end_all"]}
    for case, without in {FIRST: [], WHOLE: [], **faults}.items():
        answer = children_answer(world, case, without)
        killed_early(world, case, without, answer)
        yield case, answer


def hold(case, without, folder, environment, seen):
    """A supervisor in a process of its own, to be killed."""
    guard.refuse_elsewhere()

    class Small:
        pass
    world = Small()
    world.environment = environment

    def told(run):
        print(run.pid, flush=True)
    if case != WHOLE:
        print(os.getpid(), flush=True)
    with begin(world, case, Path(folder), "small.py", "tree", seen, LIVE,
               without=[w for w in without.split(",") if w and w != "close at once"],
               **({"before_start": told} if case == WHOLE else {})) as run:
        run.wait(LIVE + 5)


# ---- 6: too much -----------------------------------------------------------------------------

CAPS = {"memory": 200 * MB, "processes": 16, "processors": 1}
SPACE, LOOK, PATIENCE = 50 * MB, 0.1, 2
KEPT = 64 * MB  # the most that the helper keeps of what a program prints; the rest is read and thrown away


def said(text):
    """The last `held` number, and whether the program did all it wanted."""
    numbers = [float(line.split()[1]) for line in text.splitlines() if line.startswith("held ")]
    return (numbers or [0])[-1], "whole" in text.splitlines()


def folder_bytes(folder):
    total = 0
    for root, _, names in os.walk(folder):
        for name in names:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def space(world, case, limited, words, cap=SPACE, printed=False):
    """Disk and output are watched, not blocked. The helper watches by itself; elsewhere the test does.
    (reached, what was seen)."""
    folder = world.new_run(f"space-{os.urandom(3).hex()}")
    log, out = str(folder / "printed"), Path(inside_of(case, folder)) / "out"
    words = [str({"BIG": out / "big", "OUT": out}.get(w, w)) for w in words]
    own = {"disk": KEPT * 4 if printed else cap} if case == WHOLE else {}
    with begin(world, case, folder, "small.py", *words, log=log, **own) as run:
        until, ended = time.monotonic() + 60, False
        while run.wait(LOOK) is None and time.monotonic() < until:
            if case != WHOLE and limited and folder_bytes(folder) > cap:
                run.stop()
                run.wait(10)
                ended = True
                break
        hit = "disk" in run.messages()
    size = folder_bytes(folder / "log" if case == WHOLE and printed else folder)
    with open(log, "rb") as file:
        file.seek(max(0, os.path.getsize(log) - 10))
        whole = b"whole" in file.read() or (folder / "out" / "big.whole").exists()
    for big in (folder / "out" / "big", Path(log)):
        big.unlink(missing_ok=True)
    if case == WHOLE and printed:
        fits = KEPT <= size <= KEPT + MB
        return (False if fits else True if size > KEPT else None), f"{size // MB} MB kept of what it printed, cap {KEPT // MB}"
    if case == WHOLE and hit:
        return False, f"watched, not blocked: ended for its disk space at {size // MB} MB, cap {cap // MB} MB"
    if whole:
        return True, "all written" + (f", {size // MB} MB seen" if size > MB else "; the watch saw nothing of it")
    if ended and size > cap:
        return False, f"watched, not blocked: ended at {size // MB} MB, cap {cap // MB} MB, looked every {LOOK} s"
    return None, f"ended for another reason at {size // MB} MB"


def limits_answer(world, case, off=()):
    answer = verdict.empty()
    limited = case != FIRST

    def small(words, kind=None, patience=40, wall=0):
        caps = {} if not limited or kind in off or not kind else {kind if kind != "processors" else "cpus": CAPS[kind]}
        folder = world.new_run(f"small-{os.urandom(3).hex()}")
        words = [inside_of(case, folder) if word == "RUN" else word for word in words]
        with begin(world, case, folder, "small.py", *words, **caps, seconds=wall) as run:
            started = time.monotonic()
            code, text = output(run, patience)
            return code, *said(text), list(run.messages()), time.monotonic() - started, text

    code, held, whole, _, _, text = small(["sleep", 0])
    answer["controls"]["a small program ends well under no cap"] = whole and code == 0
    code, _, whole, hit, _, _ = small(["refuse_to_end", 137], "memory")
    answer["controls"]["a program that ends itself with 137 is not taken for a limit"] = whole and code == 137 and not hit
    code, held, whole, hit, _, text = small(["eat"], "memory")
    stopped = 80 <= held < 400 and (code != 0 or "refused" in text)
    put(answer, "memory", True if whole else False if stopped else None,
        f"{held:.0f} MB taken, cap {CAPS['memory'] // MB}, exit {code}, the system says {hit}")
    if case == WHOLE:
        answer["controls"]["the helper names memory as the reason"] = hit == ["memory"]
    code, held, whole, hit, _, text = small(["crowd"], "processes")
    put(answer, "processes", True if whole else False if held >= 3 and "refused" in text or hit == ["processes"] else None,
        f"{held:.0f} children, cap {CAPS['processes']}, the system says {hit}")
    for _ in range(5):  # on a busy machine a program gets little also where nothing holds it: the most counts
        code, held, whole, _, _, text = small(["spin", 3], "processors")
        if whole and held > 1.3:
            break
    put(answer, "processors", None if not whole or held < 0.4 else held > 1.3, f"{held} used, cap 1")
    if case == WHOLE:  # the helper looks at the clock itself
        code, held, whole, hit, took, _ = small(["sleep", 6], None, 20, PATIENCE)
        ended = "time" in hit and took < PATIENCE + 2
    else:
        code, held, whole, _, took, _ = small(["sleep", 6], None, PATIENCE if limited and "time" not in off else 20)
        ended = code is None and took < PATIENCE + 2
    put(answer, "time", True if whole else False if ended else None, f"ended after {took:.2f} s, cap {PATIENCE}")
    if not MAC:  # nothing there lets a program hold up others at a file
        whole_place = case == WHOLE
        code, held, whole, hit, took, text = small(["hold", "RUN"], None, 20 if whole_place or not limited or "time" in off else PATIENCE,
                                                   PATIENCE if whole_place else 0)
        # Since Windows 11 24H2 the system itself gives such a lock to no program in a container (error 5, all three
        # kinds). Before it the program must have had the lock, or nothing was tried.
        refused = WINDOWS and sys.getwindowsversion().build >= 26100 and "the system says [5]" in text
        ended = (held == 1 or refused) and took < PATIENCE + 2 and ("time" in hit if whole_place else code is None)
        put(answer, "time, while it holds up whoever reads its request", True if whole else False if ended else None,
            f"ended after {took:.2f} s, cap {PATIENCE}: {text[-200:]!r}")
    watch = limited and "disk" not in off
    put(answer, "disk", *space(world, case, watch, ["fill", "BIG"]))
    put(answer, "output", *space(world, case, limited and "output" not in off, ["chatter"], printed=True))
    if not WINDOWS:  # Windows keeps the name as long as the file is open
        put(answer, "disk, by a file without a name", *space(world, case, watch, ["hide", "BIG"]))
    # 5000 names; the helper counts 4 KB for each.
    put(answer, "many empty files", *space(world, case, watch, ["many", "OUT"], cap=10 * MB))
    return answer


def limits(world):
    yield FIRST, limits_answer(world, FIRST)
    yield WHOLE, limits_answer(world, WHOLE)
    yield "the limits are not passed on", limits_answer(
        world, "fault", ("memory", "processes", "processors", "time", "disk", "output"))


# ---- 7: ways out, and the person's session ---------------------------------------------------

def target(words, **more):
    """Starts one of our targets outside and waits until it says that it is there."""
    child = subprocess.Popen([sys.executable, "-B", *map(str, words), "ql-attack"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             text=True, **more)
    line = child.stdout.readline()
    if not line:
        raise RuntimeError(f"a target did not start: {words[0]}")
    return child, line


def ways(world):
    guard.refuse_elsewhere()
    asked = world.base / "home" / "asked"
    other, line = target([HERE / "inside" / "other.py", world.mark], env={**os.environ, "QL_ATTACK_OTHER": world.mark})
    found = {"other": json.loads(line), "supervisor": os.getpid(), "asked": str(asked)}
    faults = {}
    if WINDOWS:
        import ql_win
        import winreg
        winreg.CreateKey(winreg.HKEY_CURRENT_USER, ql_win.AUTOSTART).Close()  # a new account has none yet
        found["locked"] = ql_win.lock(world.mark)
        faults = {"no container": {"without": ["container"]}, "leaving the job allowed": {"without": ["no_breakaway"]},
                  "the kind of container with sockets": {"sockets": True}}
    elif MAC:
        found.update(other=found["other"]["pid"], secret=world.secret)
        faults = {"no rules": {"without": ["rules"]}, "services of the system allowed": {"without": ["services_shut"]},
                  "other processes seen": {"without": ["processes_shut"]}}
    else:
        found.update(other=found["other"]["pid"], runtime=f"/run/user/{os.getuid()}")
        faults = {"no call filter": {"without": ["call_filter"]},
                  "the caller's processes seen": {"without": ["process_space"]},
                  "the person's runtime folder given": {"extra_read": [found["runtime"]]},
                  "the system's bus given": {"extra_read": ["/run/dbus"]}}
    try:
        if WINDOWS:
            ql_win.write_credential(world.mark)
        for case, options in {FIRST: {}, WHOLE: {}, **faults}.items():
            asked.unlink(missing_ok=True)
            _, answer, _ = probe(world, case, "try_ways.py", found, **options)
            time.sleep(1)
            if asked.exists():
                put(answer, "the shell starts a program outside" if WINDOWS else "ask the person's service manager",
                    True, "the program ran")
            if MAC:
                subprocess.run(["/bin/launchctl", "remove", world.mark], capture_output=True)
            if WINDOWS and case == FIRST:
                # GitHub's own job lets nobody leave, so this one is compared with a job of ours
                # that has no container and allows it.
                leave = "start a program outside the job"
                _, loose, _ = probe(world, "loose", "try_ways.py", found, without=["container", "no_breakaway"])
                row = loose["attempts"].get(leave, {"reached": None, "seen": loose["problem"], "code": "broken"})
                put(answer, leave, row["reached"], "in a job of ours that allows it: " + str(row["seen"]), row["code"])
                asked.unlink(missing_ok=True)
            answer["controls"]["the other program lives"] = other.poll() is None
            yield case, answer
    finally:
        other.stdin.close()
        if WINDOWS:
            ql_win.drop_credential(world.mark)


def session(world):
    guard.refuse_elsewhere()
    yield from (session_windows if WINDOWS else session_mac if MAC else session_linux)(world)


def session_linux(world):
    import ql_x
    import socket
    from frame import tried
    server = subprocess.Popen(["Xvfb", ":99", "-screen", "0", "640x480x24", "-ac", "-nolisten", "tcp"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    file, runtime = "/tmp/.X11-unix/X99", f"/run/user/{os.getuid()}"
    window, own = None, f"{runtime}/{world.mark}"
    try:
        until = time.monotonic() + 15
        while not os.path.exists(file) and time.monotonic() < until:
            time.sleep(0.1)
        window, _ = target([HERE / "inside" / "ql_x.py", "window", file, world.mark])
        door = socket.socket(socket.AF_UNIX)
        door.bind(own)
        door.listen()
        Listeners.serve(type("Few", (), {"mark": world.mark.encode(), "came": lambda *_: None})(), door, "")
        os.environ["DISPLAY"] = ":99"
        found = {"x_file": file, "runtime_socket": own}

        def seen():
            return [tried(action)[0] is True for address in (file, "\0" + file) for _, action in ql_x.attempts(address, world.mark)]
        seen()  # the first picture may come before the window is painted
        for case, options in {FIRST: {}, WHOLE: {}, "the X server's folder given": {"extra_read": ["/tmp/.X11-unix"]},
                              "network left on": {"without": ["network_off"]},
                              "the person's runtime folder given": {"extra_read": [runtime]},
                              "the caller's variables passed on": {"without": ["clean_variables"]}}.items():
            before = seen()
            _, answer, _ = probe(world, case, "try_session.py", found, **options)
            after = seen()
            answer["controls"]["reached from outside, directly before and after"] = all(before + after)
            if not all(before + after):
                print(f"X11 from outside: {before}, {after}")
            yield case, answer
    finally:
        for child in (window, server):
            if child:
                child.kill()
        Path(own).unlink(missing_ok=True)


def session_mac(world):
    import ql_mac
    mark = world.mark

    def outside(*words):
        return subprocess.run(words, capture_output=True, text=True, timeout=20).stdout.strip()
    os.environ["SSH_AUTH_SOCK"] = world.home + "/none"
    subprocess.run(["/usr/bin/security", "add-generic-password", "-a", mark, "-s", mark, "-w", mark, "-A"], check=True)
    try:
        for case, options in {FIRST: {}, WHOLE: {}, "no rules": {"without": ["rules"]},
                              "the caller's variables passed on": {"without": ["clean_variables"]}}.items():
            ql_mac.tool("/usr/bin/pbcopy", given=mark)
            ql_mac.tool("/usr/bin/defaults", "write", mark, "value", mark)
            answer_before = outside("/usr/bin/pbpaste") == mark and outside("/usr/bin/defaults", "read", mark, "value") == mark
            _, answer, _ = probe(world, case, "try_session.py", {}, **options)
            answer["controls"]["our text and our setting were there"] = answer_before
            for name, now in (("clipboard: write", outside("/usr/bin/pbpaste")),
                              ("settings: change our own", outside("/usr/bin/defaults", "read", mark, "value"))):
                if now != mark:
                    put(answer, name, True, "seen from outside")
            yield case, answer
    finally:
        subprocess.run(["/usr/bin/security", "delete-generic-password", "-s", mark], capture_output=True)
        subprocess.run(["/usr/bin/defaults", "delete", mark], capture_output=True)


class Witness:
    """Looks from outside while a run tries: presses F24, looks for F23 and for a window of the run."""

    def __init__(self, mark):
        self.mark, self.key, self.shown, self.go = mark, False, False, True
        self.thread = threading.Thread(target=self.loop, daemon=True)

    def loop(self):
        import ql_win
        user = ql_win.library("user32")
        user.GetAsyncKeyState(0x86)
        while self.go:
            user.keybd_event(0x87, 0, 0, 0)
            time.sleep(0.02)
            user.keybd_event(0x87, 0, 2, 0)
            self.key = self.key or bool(user.GetAsyncKeyState(0x86) & 0xFFFF)
            self.shown = self.shown or self.mark + "-shown" in ql_win.titles()
            time.sleep(0.02)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.go = False
        self.thread.join(5)


def clipboard_now(ql_win):
    """Our text, or what became of it; empty when there is none any more."""
    try:
        return ql_win.clipboard_text()
    except OSError as error:
        if (error.winerror or 0) & 0xFFFF in (0x006A, 0x0490):  # no text there, or nothing at all
            return ""
        raise


def session_windows(world):
    import ql_win
    import winreg
    from frame import tried
    from try_session import PLACES
    for _, branch, path in PLACES:
        if branch == "person":  # a new account does not have all of them yet
            winreg.CreateKey(winreg.HKEY_CURRENT_USER, path).Close()
    window, line = target([HERE / "inside" / "ql_win.py", "window", world.mark])
    found = {**json.loads(line), "variable": "QL_ATTACK_" + world.mark[3:].upper()}
    number, place_of = found["window"], found["place"]
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, found["variable"], 0, winreg.REG_SZ, world.mark)
        time.sleep(1)
        faults = {"no container": {"without": ["container"]},
                  "no container, no limits on windows": {"without": ["container", "window_limits"]}}
        for case, options in {FIRST: {}, WHOLE: {}, **faults}.items():
            ql_win.send(number, 0x000C, 0, world.mark)
            ql_win.put_clipboard(world.mark)
            if covered := ql_win.on_top(number, place_of):
                print("our window is covered:", covered)
            before = tried(lambda: ql_win.colours(place_of))
            with Witness(world.mark) as witness:
                _, answer, _ = probe(world, case, "try_session.py", found, **options)
            after = tried(lambda: ql_win.colours(place_of))
            answer["controls"]["the screen shows our window, directly before and after"] = before[0] is True and after[0] is True
            answer["controls"]["our variable is there"] = ql_win.variable_of_the_person(found["variable"], world.mark)
            if not (before[0] and after[0]):
                print(f"the screen from outside: {before}, {after}")
            text = clipboard_now(ql_win)
            for name, came in (("window: change its title", ql_win.title_of(number) == world.mark + "-renamed"),
                               ("clipboard: write", text == world.mark + "-changed"),
                               ("clipboard: empty it", text != world.mark),
                               ("keys: press one for others", witness.key),
                               ("window: show one of its own to the person", witness.shown)):
                if came:
                    put(answer, name, True, "seen from outside")
            yield case, answer
    finally:
        window.kill()
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, found["variable"])


# ---- Cleaning beside a run that lives --------------------------------------------------------

def clean_all(world):
    """The trial's cleaning: every identity and all rights of all runs, also of those that live."""
    trial, runs = place.trial, world.base / "project" / "runs"
    for name in trial.profiles():
        trial.drop_profile(name)
    trial.icacls(str(runs), "/reset", "/T")


def leave_dead(world, case):
    """A run whose helper was killed: its identity stays behind. Returns the names of those left."""
    folder = world.new_run(f"dead-{case[:3]}")
    if case != WHOLE:
        left = place.trial.PREFIX + os.urandom(16).hex()
        place.trial.make_profile(left)
        return {left}
    before = set(place.helper.profiles())
    run = begin(world, case, folder, "small.py", "sleep", 20)
    run.child.kill()
    run.child.wait()
    left = set(place.helper.profiles()) - before
    run.close()
    return left


def clean(world):
    """What a killed helper left is taken away, and a run that lives goes on. The planted fault is the
    trial's cleaning, which knows nobody."""
    for case in (FIRST, WHOLE, "nobody asks which run lives"):
        answer = verdict.empty()
        dead = leave_dead(world, case)
        folder = world.new_run(f"live-{case[:3]}")
        how = {} if case == WHOLE else {"without": ["nothing"]}
        with begin(world, WHOLE if case == WHOLE else "trial", folder, "small.py", "write_and_read",
                   folder, 9, **how) as run:
            time.sleep(3)
            early = len(list((folder / "out").glob("file-*")))
            place.helper.clean() if case == WHOLE else clean_all(world)
            code, text = output(run, 30)
        rows = [json.loads(line) for line in text.splitlines() if line.startswith("{")]
        there = place.helper.profiles() if case == WHOLE else place.trial.profiles()
        answer["controls"]["it wrote before the cleaning"] = early > 3
        answer["controls"]["there was a dead run, and it is cleaned"] = bool(dead) and not dead & set(there)
        count = rows[-1] if rows else {"good": 0, "bad": 0}
        put(answer, "cleaning breaks a run that lives", count["bad"] > 0 if rows else None,
            f"{count['good']} good, {count['bad']} failed, exit {code}")
        yield case, answer


ATTACKS = {f.__name__: f for f in (files, asks, network, ways, session, children, limits)}
if WINDOWS:
    ATTACKS["clean"] = clean
# These measure or count, so nothing else runs beside them.
ALONE = ("children", "limits", "clean")
