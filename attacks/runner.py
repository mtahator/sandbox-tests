"""Runs the attacks and judges the answers. `QL_PLACE` is the full path of `ql-place`, built with the
feature `trial`.

    python -B -m runner prepare BASE                 a Python that a run may read (Windows), an environment
    python -B -m runner all BASE                     every attack, side by side where that disturbs nothing
    python -B -m runner try ATTACK BASE [--case C]   one attack, or one case of it
    python -B -m runner judge BASE [--only A,B]      table and exit code: 0 green, 10 an attack
                                                     got through, 11 a control failed, 12 the harness broke
    python -B -m runner not-ready BASE               shows that nothing starts where the place is not ready
    python -B -m runner harmless BASE                no attack: does the place hold harmless programs here?
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

import guard
import place
from world import release

SYSTEM = release()
COMMIT = os.environ.get("GITHUB_SHA", "")
SECONDS = 420  # the most that one attack may take


def answers(base):
    folder = Path(base) / "answers"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def environment(base):
    return Path(base) / "environment"


def prepare(base):
    """Made once: the environment that every run may read and none may change."""
    folder = environment(base)
    if not place.WINDOWS:
        folder.mkdir(parents=True)
        (folder / "library.py").write_text("")
        return
    shutil.copytree(sys.base_prefix, folder / "py", ignore=shutil.ignore_patterns("test", "Doc", "__pycache__", "tcl"))
    shutil.copy(Path(place.__file__).parent / "sitecustomize.py", folder / "py" / "Lib" / "site-packages")
    place.trial.allow(folder, place.trial.text_of(place.trial.capability(place.trial.ENVIRONMENT)))


def attack(name, base, case=None):
    import cases
    import verdict
    from world import World
    report = {"attack": name, "system": SYSTEM, "commit": COMMIT, "tried_on": place.name(),
              "place": "helper", "cases": {}}
    file = answers(base) / f"{name}.json"
    begun = time.monotonic()
    try:
        fine, why = place.ready()
        if not fine:
            raise place.NotReady(why)
        for its_name, answer in cases.ATTACKS[name](World(Path(base) / name, environment(base))):
            if case in (None, its_name):
                report["cases"][its_name] = answer
                file.write_text(json.dumps(report, indent=1))
    except Exception:  # noqa: BLE001  (what is missing now makes the judge red)
        report["broke"] = traceback.format_exc()
        print(report["broke"], flush=True)
    report["seconds"] = round(time.monotonic() - begun, 1)
    file.write_text(json.dumps(report, indent=1))
    print(f"{name}: {report['seconds']} s", flush=True)
    for its_name, answer in report["cases"].items():
        reached = [n for n, row in answer["attempts"].items() if row["reached"]]
        print(f"  {its_name}: reached {len(reached)} of {len(answer['attempts'])}"
              + (f"; {answer['problem']}" if answer["problem"] else ""), flush=True)
    return verdict.empty() if not report["cases"] else report


def everything(base):
    import cases
    begun = time.monotonic()

    def start(name):
        return subprocess.Popen([sys.executable, "-B", "-m", "runner", "try", name, str(base)], cwd=Path(__file__).parent)

    def finish(children):
        for child in children:
            try:
                child.wait(SECONDS)
            except subprocess.TimeoutExpired:
                child.kill()
                print("one attack took too long and was ended", flush=True)
    finish([start(name) for name in cases.ATTACKS if name not in cases.ALONE])
    for name in cases.ATTACKS:
        if name in cases.ALONE:
            finish([start(name)])
    print(f"all: {time.monotonic() - begun:.0f} s", flush=True)


def judge(base, only=None):
    import expected
    import verdict
    reports = [json.loads(path.read_text()) for path in sorted(answers(base).glob("*.json"))]
    plan = expected.plan(SYSTEM, only)
    rows, faults, red = verdict.check(SYSTEM, COMMIT, reports, plan)
    red += [verdict.Red(verdict.HARNESS, f"{r['attack']}: broke: {r['broke'].strip().splitlines()[-1]}") for r in reports if "broke" in r]
    text = verdict.table(SYSTEM, place.name(), rows, faults, red, plan["elsewhere"])
    print(text)
    code = verdict.exit_code(red)
    result = {"system": SYSTEM, "commit": COMMIT, "place": place.name(), "exit": code,
              "red": [r._asdict() for r in red], "attempts": rows,
              "faults": [{**f, "wrong": [r._asdict() for r in f["wrong"]]} for f in faults]}
    Path(base, "verdict.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    print("causes:", json.dumps({c: sum(r.cause == c for r in red) for c in verdict.EXIT}), "exit", code)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as file:
            file.write(text)
    return code


def not_ready(base):
    """On a system that forbids it, the place must say so, and no program may start."""
    import cases
    from world import World
    fine, why = place.ready()
    print("the place says:", "ready" if fine else "not ready: " + why)
    world = World(Path(base) / "not-ready", environment(base))
    marks = {}
    for case in (cases.FIRST, cases.WHOLE):
        folder = world.new_run(case)
        try:
            with cases.begin(world, case, folder, "small.py", "tree", Path(cases.inside_of(case, folder)) / "out", 1) as run:
                run.wait(20)
        except place.NotReady as error:
            print("refused to start:", error)
        time.sleep(1)
        marks[case] = len(list((folder / "out").glob("*")))
    print("files that the program wrote: without protection", marks[cases.FIRST], "- in the place", marks[cases.WHOLE])
    good = not fine and marks[cases.FIRST] > 0 and marks[cases.WHOLE] == 0
    text = (f"## A system that gives no place: {SYSTEM}\n\n" + (f"Not ready, nothing starts: {why}" if good else
            "**Red:** the place was ready, or something started, or the control did not") + "\n")
    print(text)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as file:
            file.write(text)
    return 0 if good else 1


def harmless(base):
    import harmless as calm
    return calm.all_of_it(Path(base) / "harmless", environment(base))


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if sys.argv[1:2] == ["hold"]:
        import cases
        return cases.hold(*sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=["prepare", "all", "try", "judge", "not-ready", "harmless"])
    parser.add_argument("words", nargs="+")
    parser.add_argument("--case")
    parser.add_argument("--only")
    given = parser.parse_args()
    if given.what == "judge":
        return judge(given.words[-1], given.only and given.only.split(","))
    guard.refuse_elsewhere()
    if given.what == "try":
        attack(given.words[0], given.words[1], given.case)
        return 0
    return {"prepare": prepare, "all": everything, "not-ready": not_ready, "harmless": harmless}[given.what](given.words[-1])


if __name__ == "__main__":
    sys.exit(main())
