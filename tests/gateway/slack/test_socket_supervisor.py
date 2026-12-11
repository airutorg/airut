# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Tests for SocketModeSupervisor."""

import threading
from unittest.mock import MagicMock, patch

from airut.gateway.channel import ChannelHealth, ChannelStatus
from airut.gateway.slack.socket_supervisor import (
    _CONNECT_RETRY_CHECKS,
    _REPLACE_AFTER_CHECKS,
    SocketModeSupervisor,
)


_MODULE = "airut.gateway.slack.socket_supervisor"


class _FlappingClient:
    """Socket Mode client whose sessions never survive between checks.

    Models the reported reconnect loop: the SDK keeps establishing new
    sessions that fail right away, so every watchdog check sees either
    no connection or a session it has not seen before.
    """

    def __init__(self) -> None:
        self.on_close_listeners: list[object] = []
        self.on_error_listeners: list[object] = []
        self._sessions = 0

    def is_connected(self) -> bool:
        return self._sessions % 2 == 0

    def session_id(self) -> str:
        self._sessions += 1
        return f"S{self._sessions}"


def _flapping_handler() -> MagicMock:
    handler = MagicMock()
    handler.client = _FlappingClient()
    return handler


def _stable_handler(session_id: str = "STABLE") -> MagicMock:
    handler = MagicMock()
    handler.client.is_connected.return_value = True
    handler.client.session_id.return_value = session_id
    handler.client.on_close_listeners = []
    handler.client.on_error_listeners = []
    return handler


def _started(*handlers: MagicMock) -> tuple[SocketModeSupervisor, MagicMock]:
    factory = MagicMock(side_effect=list(handlers))
    supervisor = SocketModeSupervisor(factory)
    supervisor.start()
    return supervisor, factory


def _check(supervisor: SocketModeSupervisor, times: int) -> None:
    for _ in range(times):
        supervisor._check_session()


class TestLifecycle:
    def test_construction_builds_handler(self) -> None:
        handler = _stable_handler()
        supervisor = SocketModeSupervisor(lambda: handler)
        assert supervisor._handler is handler
        handler.connect.assert_not_called()

    def test_start_installs_listeners_and_connects(self) -> None:
        handler = _stable_handler()
        supervisor, _ = _started(handler)

        handler.connect.assert_called_once()
        assert supervisor._on_ws_close in handler.client.on_close_listeners
        assert supervisor._on_ws_error in handler.client.on_error_listeners
        assert supervisor.status.health == ChannelHealth.CONNECTED

    def test_stop_without_start_is_repeatable(self) -> None:
        handler = _stable_handler()
        supervisor = SocketModeSupervisor(lambda: handler)

        supervisor.stop()
        supervisor.stop()

        assert handler.close.call_count == 2

    def test_missing_close_listeners_logged(self) -> None:
        handler = _stable_handler()
        del handler.client.on_close_listeners
        with patch(f"{_MODULE}.logger") as mock_logger:
            _started(handler)
        mock_logger.warning.assert_any_call(
            "Socket Mode client has no 'on_close_listeners'; "
            "close events will not be tracked"
        )

    def test_missing_error_listeners_logged(self) -> None:
        handler = _stable_handler()
        del handler.client.on_error_listeners
        with patch(f"{_MODULE}.logger") as mock_logger:
            _started(handler)
        mock_logger.warning.assert_any_call(
            "Socket Mode client has no 'on_error_listeners'; "
            "error events will not be tracked"
        )


class TestStatus:
    def test_silent_disconnect_reports_degraded(self) -> None:
        """A dropped connection is DEGRADED even without a close event.

        The SDK can close a stale connection, and fail to reconnect,
        without calling the close or error listeners.
        """
        handler = _stable_handler()
        supervisor, _ = _started(handler)

        handler.client.is_connected.return_value = False

        assert supervisor.status == ChannelStatus(
            health=ChannelHealth.DEGRADED,
            message="Socket Mode disconnected, reconnecting",
        )

    def test_close_reason_reported_while_disconnected(self) -> None:
        handler = _stable_handler()
        supervisor, _ = _started(handler)

        supervisor._on_ws_close(1006, "abnormal closure")
        handler.client.is_connected.return_value = False

        assert supervisor.status == ChannelStatus(
            health=ChannelHealth.DEGRADED,
            message="WebSocket closed (code=1006)",
        )

    def test_error_reason_reported_while_disconnected(self) -> None:
        handler = _stable_handler()
        supervisor, _ = _started(handler)

        supervisor._on_ws_error(ConnectionError("network down"))
        handler.client.is_connected.return_value = False

        assert supervisor.status == ChannelStatus(
            health=ChannelHealth.DEGRADED,
            message="WebSocket error: network down",
            error_type="ConnectionError",
        )

    def test_error_on_live_connection_stays_connected(self) -> None:
        """An error event that leaves the connection up is not DEGRADED.

        Otherwise a quiet workspace would show a stale warning until
        the next disconnect.
        """
        supervisor, _ = _started(_stable_handler())

        supervisor._on_ws_error(ValueError("bad frame"))

        assert supervisor.status.health == ChannelHealth.CONNECTED


class TestSessionWatchdog:
    def test_stuck_reconnect_loop_replaces_handler(self) -> None:
        """A client whose sessions never hold is replaced by a fresh one.

        Regression test: after a host stall the SDK reconnected every
        ~10 s for hours, each new session failing right after its first
        message, and nothing outside the SDK stepped in.
        """
        stuck = _flapping_handler()
        fresh = _stable_handler()
        supervisor, factory = _started(stuck, fresh)
        supervisor._on_ws_error(BrokenPipeError(32, "Broken pipe"))

        _check(supervisor, _REPLACE_AFTER_CHECKS - 1)
        assert factory.call_count == 1
        stuck.close.assert_not_called()
        assert supervisor.status.health == ChannelHealth.DEGRADED

        supervisor._check_session()

        stuck.close.assert_called_once()
        assert factory.call_count == 2
        assert supervisor._handler is fresh
        fresh.connect.assert_called_once()
        assert supervisor._on_ws_close in fresh.client.on_close_listeners
        assert supervisor._on_ws_error in fresh.client.on_error_listeners

        # The fresh client's session holds: the disconnect reason is
        # cleared and the recovery logged once.
        with patch(f"{_MODULE}.logger") as mock_logger:
            _check(supervisor, 3)
        mock_logger.info.assert_called_once_with(
            "Slack WebSocket recovered (session stable)"
        )
        fresh.client.is_connected.return_value = False
        assert supervisor.status == ChannelStatus(
            health=ChannelHealth.DEGRADED,
            message="Socket Mode disconnected, reconnecting",
        )

    def test_replacement_reason_reported_while_disconnected(self) -> None:
        fresh = _stable_handler()
        fresh.client.is_connected.return_value = False
        supervisor, _ = _started(_flapping_handler(), fresh)

        with patch(f"{_MODULE}._WATCHDOG_INTERVAL", 5.0):
            _check(supervisor, _REPLACE_AFTER_CHECKS)

        assert supervisor.status == ChannelStatus(
            health=ChannelHealth.DEGRADED,
            message=(
                "No stable Socket Mode session for ~300s, "
                "replaced Socket Mode client (1x)"
            ),
        )

    def test_repeated_replacement_logged_as_error(self) -> None:
        """A second replacement without a stable session in between."""
        last = _stable_handler()
        last.client.is_connected.return_value = False
        supervisor, _ = _started(_flapping_handler(), _flapping_handler(), last)

        with patch(f"{_MODULE}.logger") as mock_logger:
            _check(supervisor, _REPLACE_AFTER_CHECKS)
            mock_logger.error.assert_not_called()
            _check(supervisor, _REPLACE_AFTER_CHECKS)

        mock_logger.warning.assert_called_once()
        mock_logger.error.assert_called_once()
        assert "(2x)" in supervisor.status.message

    def test_brief_session_does_not_clear_reason(self) -> None:
        """A session seen only once is not a recovery.

        In the reported loop each new session received its first
        message before failing, which was logged as a recovery.
        """
        handler = _stable_handler("S1")
        supervisor, _ = _started(handler)
        supervisor._on_ws_error(BrokenPipeError(32, "Broken pipe"))

        supervisor._check_session()
        handler.client.is_connected.return_value = False

        assert supervisor.status.message == (
            "WebSocket error: [Errno 32] Broken pipe"
        )

    def test_stable_session_resets_count(self) -> None:
        """Only consecutive checks without a stable session count."""
        handler = _stable_handler()
        supervisor, factory = _started(handler)

        # The first check seeing the session connected is unstable too.
        handler.client.is_connected.return_value = False
        _check(supervisor, _REPLACE_AFTER_CHECKS - 2)
        handler.client.is_connected.return_value = True
        _check(supervisor, 2)
        handler.client.is_connected.return_value = False
        _check(supervisor, _REPLACE_AFTER_CHECKS - 1)

        assert factory.call_count == 1
        handler.close.assert_not_called()

    def test_failed_connect_reported_and_retried(self) -> None:
        """A replacement that cannot connect is retried periodically.

        A fresh SDK client whose ``connect()`` raised (no WebSocket URL)
        has not started its own reconnect loop.
        """
        fresh = _stable_handler()
        fresh.connect.side_effect = [ConnectionError("network down"), None]
        supervisor, factory = _started(_flapping_handler(), fresh)

        _check(supervisor, _REPLACE_AFTER_CHECKS)
        fresh.client.is_connected.return_value = False

        assert supervisor.status == ChannelStatus(
            health=ChannelHealth.DEGRADED,
            message="Socket Mode connect failed: network down",
            error_type="ConnectionError",
        )

        _check(supervisor, _CONNECT_RETRY_CHECKS - 1)
        assert fresh.connect.call_count == 1
        supervisor._check_session()
        assert fresh.connect.call_count == 2

        # Connected now: no further retries.
        _check(supervisor, _CONNECT_RETRY_CHECKS)
        assert fresh.connect.call_count == 2
        assert factory.call_count == 2

    def test_close_failure_still_replaces(self) -> None:
        """An error closing the old client does not block replacement."""
        stuck = _flapping_handler()
        stuck.close.side_effect = RuntimeError("close failed")
        fresh = _stable_handler()
        supervisor, _ = _started(stuck, fresh)

        _check(supervisor, _REPLACE_AFTER_CHECKS)

        fresh.connect.assert_called_once()
        assert supervisor._handler is fresh


class TestWatchdogThread:
    def test_checks_until_stopped(self) -> None:
        """The thread keeps checking after an error; stop() joins it."""
        handler = _stable_handler()
        checked = threading.Event()
        calls = 0

        def is_connected() -> bool:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("boom")
            checked.set()
            return True

        handler.client.is_connected.side_effect = is_connected
        with patch(f"{_MODULE}._WATCHDOG_INTERVAL", 0.001):
            supervisor, _ = _started(handler)
            assert checked.wait(timeout=5)
            supervisor.stop()

        assert supervisor._watchdog_thread is not None
        assert not supervisor._watchdog_thread.is_alive()
        handler.close.assert_called_once()

    def test_stop_waits_for_replacement_in_progress(self) -> None:
        """stop() closes the replacement, never a handler mid-swap.

        The watchdog is blocked closing the old client, before the swap:
        a stop() that did not wait for it would close the old client a
        second time and leave the replacement running.
        """
        stuck = _flapping_handler()
        fresh = _stable_handler()
        closing = threading.Event()
        release = threading.Event()

        def blocking_close() -> None:
            closing.set()
            assert release.wait(timeout=5)

        stuck.close.side_effect = blocking_close
        with (
            patch(f"{_MODULE}._WATCHDOG_INTERVAL", 0.001),
            patch(f"{_MODULE}._REPLACE_AFTER_CHECKS", 1),
        ):
            factory = MagicMock(side_effect=[stuck, fresh])
            supervisor = SocketModeSupervisor(factory)
            supervisor.start()
            assert closing.wait(timeout=5)

            stopper = threading.Thread(target=supervisor.stop)
            stopper.start()
            assert supervisor._watchdog_stop.wait(timeout=5)
            release.set()
            stopper.join(timeout=5)

        assert not stopper.is_alive()
        assert supervisor._watchdog_thread is not None
        assert not supervisor._watchdog_thread.is_alive()
        stuck.close.assert_called_once()
        fresh.connect.assert_called_once()
        fresh.close.assert_called_once()
        assert factory.call_count == 2
