"""The pure parts: safety catch and plan."""

import unittest

import expected
import guard
import verdict


class Rest(unittest.TestCase):
    def test_safety_catch(self):
        good = dict(guard.NEEDED)
        self.assertTrue(guard.hosted(good))
        for name in good:
            for value in ("", "TRUE ", "True", None):
                changed = {k: v for k, v in {**good, name: value}.items() if v is not None}
                self.assertFalse(guard.hosted(changed), changed)

    def test_every_attempt_has_expected_refusals(self):
        for system in (expected.U22, expected.W22, expected.W25, expected.ORDINARY, expected.W11, *expected.MACS):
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
