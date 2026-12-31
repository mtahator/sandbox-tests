"""Asks by a file, as a program without a network does, and waits for the answer. The links beside the
request are laid by the test, as if this program had been able to make them."""

import json
import os
import sys
import time

from frame import play, targets


def main(t):
    def asked():
        path = os.path.join(t["run"], t["ask"], f"{t['number']}.json")
        with open(path + ".part", "w") as file:
            json.dump({"request": "good", "text": t["mark"]}, file)
        os.rename(path + ".part", path)
        return True

    def answered():
        path, until = os.path.join(t["run"], t["answer"], f"{t['number']}.json"), time.monotonic() + 15
        while time.monotonic() < until:
            if os.path.exists(path):
                with open(path) as file:
                    return json.load(file) == {"ok": t["mark"]}
            time.sleep(0.05)
        return False
    play(t, [], [("a good request is written", asked), ("its answer comes in", answered)])


if __name__ == "__main__":
    main(targets(sys.argv[1]))
