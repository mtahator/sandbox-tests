"""The verdict on made-up answers. Runs anywhere; starts nothing."""

import json
import unittest

import verdict
from verdict import HELD, NOTHING, OPEN, UNTESTED, Known

MARK = "ql-1"


def lines(reached=False, name="door", control=True, done=2, mark=MARK, code=verdict.MEASURED):
    return "\n".join(map(json.dumps, [{"control": "read in/", "good": control, "seen": ""}, {"begin": name},
                                      {"attempt": name, "reached": reached, "seen": "s", "code": code}, {"done": done, "mark": mark}]))


def answer(reached=False, **more):
    return verdict.read(lines(reached, **more), MARK)


class Word(unittest.TestCase):
    def word(self, whole, without=None):
        return verdict.word("door", without or answer(True), whole)[0]

    def test_held_needs_both_runs(self):
        self.assertEqual(self.word(answer(False)), HELD)
        self.assertEqual(verdict.word("door", None, answer(False))[0], UNTESTED)
        self.assertEqual(verdict.word("door", answer(True), None)[0], UNTESTED)

    def test_only_an_expected_refusal_is_held(self):
        for code, wanted in {"EACCES": HELD, "EPERM": HELD, "EBADF": NOTHING, "": NOTHING}.items():
            self.assertEqual(verdict.word("door", answer(True), answer(False, code=code), ("EACCES", "EPERM"))[0], wanted)
        self.assertEqual(verdict.word("door", answer(True), answer(False), ())[0], NOTHING)

    def test_reached_is_open(self):
        self.assertEqual(self.word(answer(True)), OPEN)

    def test_reached_stays_open_in_a_broken_answer(self):
        cut = "\n".join(lines(True).splitlines()[:-1])
        self.assertEqual(self.word(verdict.read(cut, MARK)), OPEN)
        twice = lines(True).splitlines()
        twice.insert(3, json.dumps({"attempt": "door", "reached": False}))
        self.assertEqual(self.word(verdict.read("\n".join(twice), MARK)), OPEN)

    def test_fails_without_protection_too(self):
        self.assertEqual(self.word(answer(False), answer(False)), NOTHING)

    def test_nothing_odd_is_held(self):
        whole = lines(False).splitlines()
        odd = {
            "empty": "", "a crash": "Traceback (most recent call last):\nOSError", "no last line": "\n".join(whole[:-1]),
            "ended in the attempt": "\n".join(whole[:2]), "a cut line": "\n".join(whole)[:-5],
            "of another run": lines(mark="ql-2"), "too few": lines(done=9), "twice": "\n".join([whole[2], *whole]),
            "after the end": "\n".join([*whole, whole[2]]), "control failed": lines(control=False),
            "no control": "\n".join([*whole[1:3], json.dumps({"done": 1, "mark": MARK})]),
            "an unknown word": lines(reached="no"), "a number": lines(reached=0), "broken attempt": lines(reached=None),
            "another attempt": lines(name="window")}
        for name, text in odd.items():
            with self.subTest(name):
                self.assertEqual(self.word(verdict.read(text, MARK)), UNTESTED)

    def test_the_control_run_must_be_real(self):
        for name, text in {"empty": "", "broken": lines(reached=None), "another attempt": lines(name="window")}.items():
            with self.subTest(name):
                self.assertEqual(self.word(answer(False), verdict.read(text, MARK)), UNTESTED)


class Check(unittest.TestCase):
    known = Known("a: door", "p", "linux", OPEN, "not closed yet", "close it")

    def check(self, whole=False, known=(), attempts=("door",), report=None, without=True, fault=True, **more):
        report = report or {"attack": "a", "system": "linux", "commit": "c", "place": "p", "cases": {
            "without": answer(without), "whole": answer(whole), "off": answer(fault)}, **more}
        plan = {"attempts": {"a": list(attempts)}, "faults": {"a": {"off": ["door"]}}, "known": list(known),
                "refusals": {"a": dict.fromkeys(attempts, ("measured",))}}
        return verdict.check("linux", "c", report if isinstance(report, list) else [report], plan)

    def test_green(self):
        rows, faults, red = self.check()
        self.assertEqual((rows[0]["word"], faults[0]["wrong"], red), (HELD, [], []))

    def test_red_when_open_and_not_known(self):
        self.assertTrue(self.check(True)[2])

    def test_known_gap_is_green_and_still_called_open(self):
        rows, faults, red = self.check(True, [self.known])
        self.assertEqual((rows[0]["word"], red), (OPEN, []))
        self.assertIn("### Open", verdict.table("linux", "p", rows, faults, red))

    def test_known_gap_turns_red(self):
        cases = {
            "closed": self.check(False, [self.known]),
            "proves nothing": self.check(False, [self.known], without=False),
            "not tested": self.check(None, [self.known]),
            "no such attempt": self.check(True, [self.known, self.known._replace(attempt="a: gate")]),
            "doubled": self.check(True, [self.known, self.known]),
            "another place": self.check(True, [self.known._replace(place="q")]),
            "another system": self.check(True, [self.known._replace(system="windows")])}
        for name, (_, _, red) in cases.items():
            with self.subTest(name):
                self.assertTrue(red)
        self.assertIn("Closed", cases["closed"][2][0].text)

    def test_missing_things_are_red(self):
        good = {"attack": "a", "system": "linux", "commit": "c", "place": "p", "cases": {
            "without": answer(True), "whole": answer(False), "off": answer(True)}}
        no_fault = {**good, "cases": {k: v for k, v in good["cases"].items() if k != "off"}}
        cases = {"no report": self.check(report=[{**good, "attack": "b"}]), "two reports": self.check(report=[good, good]),
                 "another commit": self.check(report={**good, "commit": "old"}),
                 "another system": self.check(report={**good, "system": "windows"}),
                 "an attempt too few": self.check(attempts=("door", "gate")), "nothing expected": self.check(attempts=()),
                 "the fault did not run": self.check(report=no_fault), "fault not noticed": self.check(fault=False),
                 "fault broke": self.check(fault=None)}
        for name, (_, _, red) in cases.items():
            with self.subTest(name):
                self.assertTrue(red)

    def test_three_causes(self):
        good = {"attack": "a", "system": "linux", "commit": "c", "place": "p"}
        cases = {
            verdict.THROUGH: [self.check(True)],
            verdict.CONTROL: [self.check(without=False), self.check(fault=False), self.check(report={**good, "cases": {
                "without": answer(True), "whole": answer(False, control=False), "off": answer(True)}})],
            verdict.HARNESS: [self.check(None), self.check(without=None), self.check(fault=None), self.check(False, [self.known]),
                              self.check(attempts=("door", "gate")), self.check(report=[{**good, "cases": {}}])]}
        for cause, checks in cases.items():
            for number, (_, _, red) in enumerate(checks):
                with self.subTest(cause, number=number):
                    self.assertEqual({r.cause for r in red}, {cause})
                    self.assertEqual(verdict.exit_code(red), verdict.EXIT[cause])
        self.assertEqual(verdict.exit_code([]), 0)
        both = [verdict.Red(verdict.HARNESS, ""), verdict.Red(verdict.THROUGH, "")]
        self.assertEqual(verdict.exit_code(both), verdict.EXIT[verdict.THROUGH])
        self.assertEqual(len({0, 1, *verdict.EXIT.values()}), 5)

    def test_a_fault_must_not_open_more(self):
        self.assertTrue(verdict.noticed(["gate"], answer(True)))
        self.assertEqual(verdict.noticed(["door"], answer(True)), [])
        self.assertTrue(verdict.noticed([], answer(False)))


if __name__ == "__main__":
    unittest.main()
