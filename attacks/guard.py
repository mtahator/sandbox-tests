"""The safety catch: attacks run only on throw-away machines hosted by GitHub."""

import os
import sys

NEEDED = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}


def hosted(environment=None):
    environment = os.environ if environment is None else environment
    return all(environment.get(name) == value for name, value in NEEDED.items())


def refuse_elsewhere():
    if not hosted():
        sys.exit("refused: this program runs only on a throw-away machine hosted by GitHub")
