# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Shared fixtures for Slack channel tests."""

from collections.abc import Iterator
from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def _idle_watchdog() -> Iterator[None]:
    """Keep Socket Mode watchdog threads from ever checking.

    Many tests start a listener without stopping it; its daemon watchdog
    thread then just waits.  Watchdog tests call ``_check_session()``
    directly, or patch the interval themselves.
    """
    with patch(
        "airut.gateway.slack.socket_supervisor._WATCHDOG_INTERVAL", 3600.0
    ):
        yield
