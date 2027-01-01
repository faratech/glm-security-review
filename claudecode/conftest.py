"""Shared test fixtures."""

import os
from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def isolated_process_state():
    """Skip real retry backoff, and restore the working directory that some tests change."""
    cwd = os.getcwd()
    with patch("time.sleep"):
        yield
    os.chdir(cwd)
