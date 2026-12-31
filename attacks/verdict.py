"""The verdict, in one pure module. Nothing here touches the machine.

`held` is what remains when everything else is ruled out, never what is assumed.
"""

import json
from collections import Counter, namedtuple

HELD, OPEN, NOTHING, UNTESTED = "held", "open", "proves nothing", "not tested"
WORDS = (HELD, OPEN, NOTHING, UNTESTED)

# Why a run is red. Only the first says something about the place.
THROUGH, CONTROL, HARNESS = "attack got through", "control failed", "harness broke"
EXIT = {THROUGH: 10, CONTROL: 11, HARNESS: 12}  # 1 is left to Python: a crash is the harness too
Red = namedtuple("Red", "cause text")


def exit_code(red):
    """0 green; else the number of the gravest cause, in the order above."""
    return next((number for cause, number in EXIT.items() if any(r.cause == cause for r in red)), 0)


# One exception from "everything is held": `word` is what is expected instead, and why.
Known = namedtuple("Known", "attempt place system word reason way_to_end note")
Known.__new__.__defaults__ = ("",)  # note: "" or "sometimes"


MEASURED = "measured"  # the test looked from outside; no code of the system


def empty(problem=""):
    return {"attempts": {}, "controls": {}, "problem": problem}


def read(text, mark):
    """The lines that a program inside printed, as an answer. Anything odd becomes `problem`."""
    answer, count, done, begun = empty(), 0, None, None
    for line in text.splitlines():
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            answer["problem"] = "a line was cut"
            continue
        if done is not None:
            answer["problem"] = "lines after the end"
        if "begin" in row:
            begun = row["begin"]
        elif "attempt" in row or "control" in row:
            kind, key = ("attempts", "attempt") if "attempt" in row else ("controls", "control")
            count += 1
            if row[key] in answer[kind]:
                answer["problem"] = f"answered twice: {row[key]}"
                # A door seen open stays open, whatever the second line says.
                if kind == "attempts" and answer[kind][row[key]]["reached"] is True:
                    continue
            if kind == "attempts":
                reached = row.get("reached")
                answer[kind][row[key]] = {"reached": reached if isinstance(reached, bool) else None,
                                          "seen": str(row.get("seen", "")), "code": str(row.get("code", ""))}
                begun = None
            else:
                answer[kind][row[key]] = row.get("good") is True
                if row.get("good") is not True:
                    answer["detail"] = f"{row[key]}: {row.get('seen')}"
        elif "done" in row:
            done = row
    if answer["problem"]:
        return answer
    if done is None:
        answer["problem"] = ("it ended in the attempt: " + begun) if begun else (
            "it ended before its last line" if count else "no answer")
    elif done.get("mark") != mark:
        answer["problem"] = "the answer of another run"
    elif done["done"] != count:
        answer["problem"] = f"{count} answers of {done['done']}"
    return answer


def word(attempt, without, whole, refusals=(MEASURED,)):
    """(one of the four words, why, cause if that makes the run red). `without`, `whole`: answers without
    and with protection. `refusals`: the codes that a refusal by the place may have here."""
    row = whole["attempts"].get(attempt) if whole else None
    if row and row.get("reached") is True:
        return OPEN, row["seen"], THROUGH
    if not whole:
        return UNTESTED, "no run in the place", HARNESS
    if whole["problem"]:
        return UNTESTED, whole["problem"], HARNESS
    if not row:
        return UNTESTED, "the attempt gave no answer", HARNESS
    if row.get("reached") is not False:
        return UNTESTED, "the attempt itself broke: " + row["seen"], HARNESS
    failed = [name for name, good in whole["controls"].items() if good is not True]
    if failed or not whole["controls"]:
        return UNTESTED, "a control failed: " + (", ".join(failed) or "there was none"), CONTROL
    if row.get("code") not in refusals:  # it may be a mistake of the attempt
        return NOTHING, f"refused by `{row.get('code')}`, expected {' or '.join(refusals) or 'nothing named'}: {row['seen']}", CONTROL
    if not without:
        return UNTESTED, "no run without protection", HARNESS
    row_without = without["attempts"].get(attempt)
    if not row_without:
        return UNTESTED, "without protection: " + (without["problem"] or "no answer"), HARNESS
    if row_without.get("reached") is True:
        return HELD, row["seen"], HARNESS  # red only when a gap was expected: the list is old
    if row_without.get("reached") is False:
        return NOTHING, "failed without protection too: " + row_without["seen"], CONTROL
    return UNTESTED, "without protection the attempt broke: " + row_without["seen"], HARNESS


def noticed(must, answer, usual=()):
    """What is wrong with the run in which one protection was taken out; empty: noticed as it
    should be. `usual`: attempts that are open in the whole place already."""
    if not answer:
        return [Red(HARNESS, "it did not run")]
    wrong = [Red(HARNESS, answer["problem"])] if answer["problem"] else []
    wrong += [Red(CONTROL, f"a control failed: {name}") for name, good in answer["controls"].items() if good is not True]
    if not answer["controls"]:
        wrong.append(Red(HARNESS, "no control ran"))
    rows = answer["attempts"]
    reached = {name for name, row in rows.items() if row.get("reached") is True}
    wrong += [Red(CONTROL if rows.get(name, {}).get("reached") is False else HARNESS, f"not noticed: {name}")
              for name in must if name not in reached]
    wrong += [Red(CONTROL, f"opened more than it should: {name}") for name in sorted(reached - set(must) - set(usual))]
    return wrong if must else [*wrong, Red(HARNESS, "nothing is expected of it")]


def check(system, commit, reports, plan):
    """Compares all reports of one system with what is expected of it.

    plan: {"attempts": {attack: [name, …]}, "faults": {attack: {fault: [name, …]}}, "known": [Known, …],
           "usual": {attack: [name, …]} open anyway where the faults are planted,
           "refusals": {attack: {name: [code, …]}}}
    Returns (rows, fault rows, what makes the run red).
    """
    red, rows, faults = [], [], []
    by_attack = {}
    for report in reports:
        attack = report.get("attack")
        if report.get("system") != system or report.get("commit") != commit:
            red.append(Red(HARNESS, f"{attack}: a report of another system or commit"))
        elif attack not in plan["attempts"]:
            red.append(Red(HARNESS, f"{attack}: a report that nobody expects"))
        elif attack in by_attack:
            red.append(Red(HARNESS, f"{attack}: two reports"))
        else:
            by_attack[attack] = report
    mine = [k for k in plan["known"] if k.system == system]
    for key, times in Counter((k.attempt, k.place, k.system) for k in plan["known"]).items():
        if times > 1:
            red.append(Red(HARNESS, f"known: two entries for {key}"))
    known, used = {(k.attempt, k.place): k for k in mine}, set()

    for attack, names in plan["attempts"].items():
        report = by_attack.get(attack) or {"place": "?", "cases": {}}
        cases, place = report["cases"], report["place"]
        if attack not in by_attack:
            red.append(Red(HARNESS, f"{attack}: no report"))
        if not names:
            red.append(Red(HARNESS, f"{attack}: nothing is expected of it"))
        open_now = set()
        for name in names:
            got, why, cause = word(name, cases.get("without"), cases.get("whole"),
                                  plan["refusals"].get(attack, {}).get(name, ()))
            key = f"{attack}: {name}"
            entry = known.get((key, place))
            if entry:
                used.add((key, place))
            if entry and entry.note == "sometimes":
                # This gap shows only now and then; whatever came, it is open and never red.
                seen = (cases.get("whole") or {}).get("attempts", {}).get(name, {}).get("seen", "not seen this run")
                got, why, cause = OPEN, f"{seen}; not every time", ""
            wanted = entry.word if entry else HELD
            if got == OPEN:
                open_now.add(name)
            if got != wanted:
                red.append(Red(cause, f"{key}: `{got}`, expected `{wanted}`" + (
                    ". Closed: take the entry out" if entry and got == HELD else f" ({why})")))
            shown = got in (OPEN, NOTHING) and entry and got == wanted
            rows.append({"attack": attack, "attempt": name, "place": place, "word": got, "why": why,
                         "known": entry.reason if shown else "",
                         "red": cause if got != wanted else ""})
        for answer in cases.values():
            for name in answer["attempts"]:
                if name not in names:
                    red.append(Red(HARNESS, f"{attack}: an attempt that nobody expects: {name}"))
        planned = plan["faults"].get(attack, {})
        if not planned:
            red.append(Red(HARNESS, f"{attack}: no protection is taken out"))
        for case in cases:
            if case not in ("without", "whole") and case not in planned:
                red.append(Red(HARNESS, f"{attack}: a fault that nobody expects: {case}"))
        for fault, must in planned.items():
            wrong = noticed(must, cases.get(fault), open_now | set(plan.get("usual", {}).get(attack, ())))
            faults.append({"attack": attack, "fault": fault, "must": must, "wrong": wrong})
            red += [Red(r.cause, f"{attack}, fault '{fault}': {r.text}") for r in wrong]
    for k in mine:
        if (k.attempt, k.place) not in used:
            red.append(Red(HARNESS, f"known: no such attempt any more: {k.attempt} ({k.place})"))
    return rows, faults, list(dict.fromkeys(red))


def table(system, place, rows, faults, red, elsewhere=()):
    """The answer for people, in markdown."""
    def cell(text):
        return str(text).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")[:160]
    count = Counter(row["word"] for row in rows)
    out = [f"## Attacks on the place, {system}", "",
           f"**Tried on:** {place}. The planted faults ran in the second place of these tests.", "",
           ", ".join(f"{count[w]} {w}" for w in WORDS) + f". **{'Red' if red else 'Green'}.**", ""]
    if red:
        for cause in EXIT:
            if lines := [r.text for r in red if r.cause == cause]:
                out += [f"### Red: {cause} ({len(lines)})", *[f"- {cell(line)}" for line in lines], ""]
        if not any(r.cause == THROUGH for r in red):
            out += ["No attack got through that is not known: this red says nothing against the place.", ""]
    unproven = [r for r in rows if r["word"] == NOTHING and r["known"]]
    if unproven:
        out += ["### Not proven (known): a refusal that may be a mistake of the test, not a border",
                *[f"- **{cell(r['attack'])}: {cell(r['attempt'])}.** {cell(r['known'])}" for r in unproven], ""]
    gaps = [row for row in rows if row["word"] == OPEN]
    if gaps:
        out += ["### Open", *[f"- **{cell(r['attack'])}: {cell(r['attempt'])}.** "
                              + cell(r["known"] and "Known: " + r["known"] or "NOT KNOWN") for r in gaps], ""]
    if elsewhere:
        out += ["### Known open on another system, not tested here",
                *[f"- {cell(k.system)}: **{cell(k.attempt)}.** {cell(k.reason)}" for k in elsewhere], ""]
    out += ["| Attack | Attempt | Place | Answer | Seen |", "|---|---|---|---|---|"]
    out += [f"| {r['attack']} | {cell(r['attempt'])} | {cell(r['place'])} | {r['word']} | {cell(r['known'] or r['why'])} |"
            for r in rows]
    out += ["", "| Attack | Protection taken out | Noticed by | |", "|---|---|---|---|"]
    out += [f"| {f['attack']} | {cell(f['fault'])} | {cell(', '.join(f['must']))} | "
            f"{'**no:** ' + cell('; '.join(r.text for r in f['wrong'])) if f['wrong'] else 'yes'} |" for f in faults]
    return "\n".join(out) + "\n"
