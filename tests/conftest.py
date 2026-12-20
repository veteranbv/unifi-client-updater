"""Configure deterministic CI and explore Hypothesis profiles for pytest."""

import os

import hypothesis
import hypothesis.core as hypothesis_core


def configure_hypothesis_profiles():
    ci_examples = int(os.environ.get("HYPOTHESIS_MAX_EXAMPLES", "100"))
    explore_examples = int(os.environ.get("HYPOTHESIS_MAX_EXAMPLES", "500"))
    explore_mode = (
        getattr(hypothesis_core, "global_force_seed", None) is not None
        or os.environ.get("HYPOTHESIS_PROFILE") == "explore"
    )

    hypothesis.settings.register_profile(
        "ci",
        derandomize=True,
        database=None,
        deadline=None,
        print_blob=True,
        max_examples=ci_examples,
    )
    hypothesis.settings.register_profile(
        "explore",
        derandomize=False,
        database=None,
        deadline=None,
        print_blob=True,
        max_examples=explore_examples,
    )
    hypothesis.settings.load_profile("explore" if explore_mode else "ci")


def pytest_configure(config):
    configure_hypothesis_profiles()
