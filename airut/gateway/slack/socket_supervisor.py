# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Supervision of the Bolt SDK's Socket Mode connection.

Owns the ``SocketModeHandler``: connects it, derives connection health
from it, and replaces it when the SDK's own reconnect logic gets stuck.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable

from slack_bolt.adapter.socket_mode import SocketModeHandler

from airut.gateway.channel import ChannelHealth, ChannelStatus


logger = logging.getLogger(__name__)

#: Seconds between session watchdog checks.
_WATCHDOG_INTERVAL = 5.0

#: Consecutive watchdog checks without a stable session after which the
#: Socket Mode client is replaced (5 minutes at the default interval).
_REPLACE_AFTER_CHECKS = 60

#: After a replacement client fails to connect, the watchdog retries the
#: connect every this many checks (30 seconds at the default interval).
#: Kept well apart: each attempt calls ``apps.connections.open`` (Tier 1).
_CONNECT_RETRY_CHECKS = 6

#: Status while Socket Mode is disconnected and no close or error event
#: has said why.
_DISCONNECTED = ChannelStatus(
    health=ChannelHealth.DEGRADED,
    message="Socket Mode disconnected, reconnecting",
)


class SocketModeSupervisor:
    """Connects a ``SocketModeHandler`` and keeps a session alive.

    The SDK reconnects on its own, but can get stuck reconnecting: after
    a host stall, every new session was seen to fail right after it was
    established, indefinitely, until the process restarted.  A watchdog
    thread therefore checks the session every :data:`_WATCHDOG_INTERVAL`
    seconds.  A session counts as stable once the same session is seen
    connected on two consecutive checks.  With no stable session for
    :data:`_REPLACE_AFTER_CHECKS` consecutive checks, the watchdog
    closes the handler and connects a fresh one, which discards all of
    the SDK client's connection state and threads.

    Args:
        handler_factory: Builds a ``SocketModeHandler``.  Called once on
            construction (the SDK starts its threads then) and again
            each time the watchdog replaces the handler.
    """

    def __init__(
        self, handler_factory: Callable[[], SocketModeHandler]
    ) -> None:
        self._handler_factory = handler_factory
        # Swapped only by the watchdog thread; read by status() and
        # stop() without a lock (attribute reads are atomic).
        self._handler = handler_factory()
        # Why the connection last dropped, reported while disconnected;
        # cleared once a session is stable again.  Written under
        # _status_lock (by SDK threads and the watchdog), read without.
        self._disconnect_status: ChannelStatus | None = None
        self._status_lock = threading.Lock()
        self._watchdog_stop = threading.Event()
        self._watchdog_thread: threading.Thread | None = None
        # Watchdog state, touched only by the watchdog thread.
        self._watched_session_id: str | None = None
        self._unstable_checks = 0
        self._connect_pending = False
        self._replacements = 0

    def start(self) -> None:
        """Connect Socket Mode and start the watchdog.

        ``handler.connect()`` opens the first session and returns; the
        SDK runs it in background threads.

        Raises:
            Exception: If the first connect fails.
        """
        self._install_connection_listeners()
        self._handler.connect()
        self._watchdog_thread = threading.Thread(
            target=self._run_watchdog, name="slack-watchdog", daemon=True
        )
        self._watchdog_thread.start()

    def stop(self) -> None:
        """Stop the watchdog, then close the handler.

        The watchdog is joined first, so it cannot replace the handler
        after it has been closed.  This can wait for a replacement in
        progress, which takes as long as the SDK's socket and HTTP
        timeouts allow (longer if Slack rate-limits the request for a
        WebSocket URL).  Safe to call without ``start()`` and repeatedly.
        """
        self._watchdog_stop.set()
        if self._watchdog_thread is not None:
            self._watchdog_thread.join()
        self._handler.close()

    @property
    def status(self) -> ChannelStatus:
        """Connection health; cheap, lock-free and non-raising.

        Derived from the Socket Mode client's connection state rather
        than from close/error events alone: the SDK can drop a stale
        connection, and fail to reconnect, without firing either event,
        and an error event does not always mean the connection was lost.
        """
        if self._handler.client.is_connected():
            return ChannelStatus(health=ChannelHealth.CONNECTED)
        return self._disconnect_status or _DISCONNECTED

    def _set_disconnect_status(self, status: ChannelStatus) -> None:
        with self._status_lock:
            self._disconnect_status = status

    def _install_connection_listeners(self) -> None:
        """Install close/error listeners on the Socket Mode client."""
        client = self._handler.client
        installed = 0

        close_listeners = getattr(client, "on_close_listeners", None)
        if close_listeners is not None:
            close_listeners.append(self._on_ws_close)
            installed += 1
        else:
            logger.warning(
                "Socket Mode client has no 'on_close_listeners'; "
                "close events will not be tracked"
            )

        error_listeners = getattr(client, "on_error_listeners", None)
        if error_listeners is not None:
            error_listeners.append(self._on_ws_error)
            installed += 1
        else:
            logger.warning(
                "Socket Mode client has no 'on_error_listeners'; "
                "error events will not be tracked"
            )

        logger.debug("Installed %d connection health listener(s)", installed)

    def _on_ws_close(self, code: int, reason: str | None) -> None:
        """Handle WebSocket close — record why (the SDK reconnects)."""
        self._set_disconnect_status(
            ChannelStatus(
                health=ChannelHealth.DEGRADED,
                message=f"WebSocket closed (code={code})",
            )
        )
        logger.warning(
            "Slack WebSocket closed: code=%d reason=%s", code, reason
        )

    def _on_ws_error(self, error: Exception) -> None:
        """Handle WebSocket error — record it in case it drops the link."""
        self._set_disconnect_status(
            ChannelStatus(
                health=ChannelHealth.DEGRADED,
                message=f"WebSocket error: {error}",
                error_type=type(error).__name__,
            )
        )
        logger.warning("Slack WebSocket error: %s", error)

    def _run_watchdog(self) -> None:
        """Watchdog thread body: check the session until stopped."""
        while not self._watchdog_stop.wait(_WATCHDOG_INTERVAL):
            try:
                self._check_session()
            except Exception:
                logger.exception("Slack Socket Mode watchdog check failed")

    def _check_session(self) -> None:
        """Track session stability; replace the client if it never holds.

        A session is stable once it is seen connected, with the same
        session ID, on two consecutive checks.  Sessions that fail right
        after being established (or a client that never reconnects) are
        never seen that way, however often the SDK reconnects.  Counting
        checks rather than elapsed time keeps a host stall, which delays
        a single check, from triggering a replacement.
        """
        # Read before sampling the client, so a reason recorded after the
        # sample is not cleared below.
        reason = self._disconnect_status
        client = self._handler.client
        session_id = client.session_id() if client.is_connected() else None
        stable = (
            session_id is not None and session_id == self._watched_session_id
        )
        self._watched_session_id = session_id
        if stable:
            self._on_stable_session(reason)
            return
        self._unstable_checks += 1
        if self._unstable_checks >= _REPLACE_AFTER_CHECKS:
            self._replace_handler()
        elif (
            self._connect_pending
            and self._unstable_checks % _CONNECT_RETRY_CHECKS == 0
        ):
            self._connect()

    def _on_stable_session(self, reason: ChannelStatus | None) -> None:
        """Reset the watchdog and clear *reason* if still the latest."""
        self._unstable_checks = 0
        self._replacements = 0
        with self._status_lock:
            if reason is None or self._disconnect_status is not reason:
                return
            self._disconnect_status = None
        logger.info("Slack WebSocket recovered (session stable)")

    def _replace_handler(self) -> None:
        """Close the Socket Mode handler and connect a fresh one."""
        unstable_seconds = int(self._unstable_checks * _WATCHDOG_INTERVAL)
        self._replacements += 1
        # A repeat means a fresh client did not help either.
        log = logger.error if self._replacements > 1 else logger.warning
        log(
            "No stable Slack Socket Mode session for %d checks (~%ds); "
            "replacing the Socket Mode client (attempt %d)",
            self._unstable_checks,
            unstable_seconds,
            self._replacements,
        )
        self._unstable_checks = 0
        self._watched_session_id = None
        try:
            self._handler.close()
        except Exception:
            logger.exception("Failed to close the old Socket Mode client")
        self._handler = self._handler_factory()
        self._install_connection_listeners()
        self._set_disconnect_status(
            ChannelStatus(
                health=ChannelHealth.DEGRADED,
                message=(
                    f"No stable Socket Mode session for ~{unstable_seconds}s,"
                    f" replaced Socket Mode client ({self._replacements}x)"
                ),
            )
        )
        self._connect()

    def _connect(self) -> None:
        """Connect the current handler, recording a failure for retry.

        A fresh client's ``connect()`` raises when it cannot obtain a
        WebSocket URL; the client then has not started its own reconnect
        loop, so the watchdog retries every :data:`_CONNECT_RETRY_CHECKS`
        checks.
        """
        try:
            self._handler.connect()
        except Exception as e:
            self._connect_pending = True
            self._set_disconnect_status(
                ChannelStatus(
                    health=ChannelHealth.DEGRADED,
                    message=f"Socket Mode connect failed: {e}",
                    error_type=type(e).__name__,
                )
            )
            logger.warning("Slack Socket Mode connect failed: %s", e)
            return
        self._connect_pending = False
