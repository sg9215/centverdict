"""Shared helpers for the centverdict test suite."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402


@pytest.fixture
def engine():
    import centverdict
    return centverdict
