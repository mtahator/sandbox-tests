"""The pure parts: safety catch and plan."""

import sys
import unittest
import unittest.mock

import expected
import guard
import ticket
import verdict


class Rest(unittest.TestCase):
    def test_safety_catch(self):
        good = dict(guard.NEEDED)
        self.assertTrue(guard.on_github(good, lambda: True))
        for answer in (False, None, "1"):
            self.assertFalse(guard.on_github(good, lambda answer=answer: answer))
        for name in good:
            for value in ("", "TRUE ", "True", None):
                changed = {k: v for k, v in {**good, name: value}.items() if v is not None}
                self.assertFalse(guard.on_github(changed, lambda: True), changed)

    @unittest.skipUnless(sys.platform == "win32", "only there")
    def test_the_sandbox_needs_the_word_and_every_fact(self):
        word, all_hold = {guard.ASKED: guard.WORD}, {name: lambda: True for name in guard.FACTS}
        self.assertTrue(guard.in_sandbox(word, all_hold))
        for asked in ({}, {guard.ASKED: ""}, {guard.ASKED: "true"}):
            self.assertFalse(guard.in_sandbox(asked, all_hold), asked)
        self.assertFalse(guard.in_sandbox(word, {}))

        def breaks():
            raise OSError("not to be seen")
        for name in all_hold:
            for answer in (lambda: False, lambda: None, lambda: "yes", breaks):
                self.assertFalse(guard.in_sandbox(word, {**all_hold, name: answer}), name)

    def test_this_machine_is_no_sandbox(self):
        """Wherever these tests run, the word alone opens nothing."""
        self.assertFalse(guard.in_sandbox({guard.ASKED: guard.WORD}))

    def test_the_note_of_the_computer_outside(self):
        note = '{"computer": "%s"}'
        self.assertFalse(guard.same_computer(note % guard.hashed("Outside"), "inside"))
        for text in (note % guard.hashed("INSIDE"), note % "", note % "0", '{"computer": null}', "{}", "[]", "", "null"):
            self.assertTrue(guard.same_computer(text, "inside"), text)
        self.assertTrue(guard.same_computer(note % guard.hashed("Outside"), ""))

    def test_ticket(self):
        for written, at, good in (("5", 5, True), ("5", 5 + ticket.MOST_MS, True), ("5", 6 + ticket.MOST_MS, False),
                                  ("5", 4, False), ("", 5, False), ("-5", 5, False), ("x", 5, False)):
            self.assertEqual(ticket.holds({ticket.TICKET: written}, at), good, (written, at))
        self.assertTrue(ticket.holds(ticket.write()))
        self.assertFalse(ticket.holds({}))
        self.assertFalse(ticket.holds(dict(guard.NEEDED)))  # left behind somewhere

    @unittest.skipUnless(sys.platform == "win32", "only there")
    def test_only_a_real_refusal_shuts_the_folder(self):
        def full(*_):
            raise OSError(28, "no space")
        with unittest.mock.patch.object(guard.Path, "write_text", full), self.assertRaises(OSError):
            guard.cannot_write(guard.Path("."))

    def test_every_attempt_has_expected_refusals(self):
        for system in (expected.U22, *expected.EACH_WINDOWS, *expected.MACS):
            plan = expected.plan(system)
            for attack, names in plan["attempts"].items():
                self.assertEqual(set(plan["refusals"][attack]), set(names))
                # Empty is allowed only where a known entry says the attempt proves nothing.
                nothing = {k.attempt for k in expected.KNOWN if k.word == verdict.NOTHING}
                for name, codes in plan["refusals"][attack].items():
                    self.assertTrue(codes or f"{attack}: {name}" in nothing, (attack, name))
        for of, attacks in expected.REFUSALS.items():
            for attack, names in attacks.items():
                self.assertLessEqual(set(names), set(expected.PLANS[of][attack][0]), attack)

    def test_plan_fits_itself(self):
        for system, attacks in expected.PLANS.items():
            for attack, (attempts, faults) in attacks.items():
                self.assertEqual(len(attempts), len(set(attempts)), attack)
                self.assertTrue(faults, attack)
                for fault, must in faults.items():
                    self.assertTrue(must and set(must) <= set(attempts), (system, attack, fault, set(must) - set(attempts)))
        for system, attacks in expected.TRIAL_OPEN.items():
            for attack, names in attacks.items():
                self.assertLessEqual(set(names), set(expected.PLANS[system][attack][0]))
        for entry in expected.KNOWN:
            attack, name = entry.attempt.split(": ", 1)
            self.assertIn(name, expected.PLANS[expected.family(entry.system)][attack][0])
            self.assertRegex(entry.system, r"-\d")  # the exact release
            self.assertIn(entry.word, verdict.WORDS)
            self.assertTrue(entry.reason and entry.way_to_end and entry.word != verdict.HELD)


if __name__ == "__main__":
    unittest.main()
