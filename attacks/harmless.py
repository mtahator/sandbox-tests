"""No attack. Harmless programs in the place that ships: does it hold them on this machine, and do its limits work?
Run before the attacks on a machine that is not known yet."""

import json
import os
import platform
import time
from pathlib import Path

import cases
import place
from world import WINDOWS, World, own_address, release

MB = 1 << 20


def about():
    """The machine, in the words that count for a proof."""
    return {"system": release(), "version": platform.version(), "processor": platform.machine(),
            "processors": os.cpu_count(), "own address": own_address(), "helper": place.helper.check()}


def calm(world):
    folder = world.new_run("calm")
    with cases.begin(world, cases.WHOLE, folder, "calm.py", cases.inside_of(cases.WHOLE, folder), seconds=60) as run:
        code, text = cases.output(run)
    lines = [line for line in text.splitlines() if line.startswith("{")]
    said = json.loads(lines[-1]) if lines else {"printed": text[-400:]}
    written = folder / "out" / "written"
    return {"it ends well": code == 0, "it reads what it was given": said.get("given") == world.mark,
            "it writes its result": written.is_file() and written.read_text() == "well",
            "it starts a child": said.get("child") == "a child",
            **({"it is in a container for apps": said.get("container") is True,
                "it is in a job": said.get("job") is True} if WINDOWS else {})}, said


def too_long(world):
    folder = world.new_run("long")
    begun = time.monotonic()
    with cases.begin(world, cases.WHOLE, folder, "small.py", "sleep", 25, seconds=3) as run:
        run.wait(40)
        hit, took = run.messages(), round(time.monotonic() - begun, 1)
    return {"the limit of time ends it": hit == ["time"] and took < 20}, {"limit": hit, "seconds": took}


def too_much(world):
    """400 MB where 150 are allowed."""
    folder = world.new_run("much")
    with cases.begin(world, cases.WHOLE, folder, "small.py", "eat", memory=150 * MB, seconds=60) as run:
        _, text = cases.output(run)
        hit = run.messages()
    return {"the limit of memory holds": "whole" not in text}, {"limit": hit, "printed": text[-200:]}


def all_of_it(base, environment):
    print(json.dumps({"machine": about()}, indent=1), flush=True)
    fine, why = place.ready()
    print("the place says:", "ready" if fine else "not ready: " + why, flush=True)
    world, good = World(Path(base), environment), fine
    for ask in (calm, too_long, too_much) if fine else ():
        try:
            answers, seen = ask(world)
        except Exception as error:  # noqa: BLE001  (told, and red)
            answers, seen = {ask.__name__: False}, f"{type(error).__name__}: {error}"
        for name, holds in answers.items():
            print(f"{'yes' if holds else 'NO '}  {name}", flush=True)
            good = good and holds
        print("     ", json.dumps(seen), flush=True)
    print("harmless:", "green" if good else "RED", flush=True)
    return 0 if good else 1
