# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Telling users about tasks a restart interrupted.

A task cut off by a shutdown, a crash or a power cut leaves its record
in the ``TaskJournal``.  At the next start ``InterruptionNotifier``
first repairs the conversations those tasks were running in, so that a
reply resumes the agent's session, and then, once the channels are up,
sends each user a notice.  Nothing is sent while shutting down: there
may be no time, and after a crash there is no chance.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from airut._threads import join_if_started
from airut.claude_output import extract_session_id
from airut.conversation import (
    ConversationStore,
    ReplySummary,
    create_conversation_layout,
)
from airut.gateway.channel import (
    AuthenticationError,
    ChannelAdapter,
    ChannelHealth,
)
from airut.gateway.service.task_journal import TaskJournal, TaskRecord
from airut.sandbox import EventLog


if TYPE_CHECKING:
    from airut.gateway.service.repo_handler import RepoHandler

logger = logging.getLogger(__name__)

#: Sent when the agent had started, and its session can be resumed.
INTERRUPTED_NOTICE = (
    "Airut was restarted for maintenance while your task was running. "
    "Work so far is saved; reply to continue."
)

#: Sent when the agent never saw the message, so there is nothing to
#: continue from.
NOT_STARTED_NOTICE = (
    "Airut was restarted for maintenance before it started on your "
    "message. Please send it again."
)

#: Delay before retrying notices that could not be sent, in seconds.  It
#: doubles on each round, up to the maximum.
_RETRY_BASE_DELAY = 10
_STOP_TIMEOUT = 10
_RETRY_MAX_DELAY = 3600

#: Age, in seconds, at which an undeliverable notice is given up on.  At
#: least one attempt is made however old the record is.
_GIVE_UP_AGE = 7 * 24 * 60 * 60


def record_interrupted_reply(
    conversation_dir: Path, conversation_id: str
) -> bool:
    """Record the reply an interrupted run never got to record.

    Takes the session ID from the event log, so that the user's next
    message resumes the session.  Does nothing if the run's reply is
    already recorded.

    Args:
        conversation_dir: The conversation's directory.
        conversation_id: Conversation identifier.

    Returns:
        Whether a session that has seen the user's message can be
        resumed.
    """
    store = ConversationStore(conversation_dir)
    metadata = store.load()
    if metadata is None:
        return False
    if metadata.pending_request_text is None:
        # Recorded while shutting down, or the run ended but the user may
        # not have received its reply.
        return bool(metadata.replies and metadata.replies[-1].session_id)
    session_id = extract_session_id(EventLog(conversation_dir).read_current())
    if session_id and not _has_transcript(conversation_dir, session_id):
        session_id = None
    store.add_reply(
        conversation_id,
        ReplySummary(
            session_id=session_id or "",
            timestamp=datetime.now(tz=UTC).isoformat(),
            duration_ms=0,
            total_cost_usd=0.0,
            num_turns=0,
            is_error=True,
            request_text=metadata.pending_request_text,
            response_text=(
                INTERRUPTED_NOTICE if session_id else NOT_STARTED_NOTICE
            ),
        ),
    )
    return session_id is not None


def _has_transcript(conversation_dir: Path, session_id: str) -> bool:
    """Whether the agent saved anything of a session.

    The session is announced before its transcript is written.  Resuming
    one without a transcript fails, and would for every later message.
    """
    claude_dir = create_conversation_layout(conversation_dir).claude
    return any(
        path.name == f"{session_id}.jsonl" and path.stat().st_size > 0
        for path in claude_dir.rglob("*.jsonl")
    )


class InterruptionNotifier:
    """Sends notices about the tasks left in the journal at startup."""

    def __init__(
        self,
        journal: TaskJournal,
        repo_handlers: Mapping[str, RepoHandler],
        shutdown_event: threading.Event,
    ) -> None:
        """Initialize the notifier.

        Args:
            journal: The task journal.
            repo_handlers: The gateway's live repo handlers by repo ID.
                Read on each attempt, since a config reload may replace
                a repo's adapters.
            shutdown_event: Ends the background thread when set.
        """
        self._journal = journal
        self._repo_handlers = repo_handlers
        self._shutdown_event = shutdown_event
        # By repo ID: a repo that fails to initialize at startup may be
        # added later by a config reload.
        self._unrecovered: dict[str, list[TaskRecord]] = {}
        self._ready: dict[str, list[TaskRecord]] = {}
        self._threads: list[threading.Thread] = []

    def load(self) -> None:
        """Read which tasks the last shutdown interrupted.

        Call once, before any listener starts: records of new tasks
        would look like interrupted ones.  Errors are logged, never
        raised: they must not keep the gateway from starting.
        """
        try:
            records = self._journal.load()
        except OSError as e:
            logger.error("Failed to read the task journal: %s", e)
            return
        for record in records:
            if record.repo_id not in self._repo_handlers and _expired(record):
                self._journal.remove(record.task_id)
                continue
            self._unrecovered.setdefault(record.repo_id, []).append(record)
        if records:
            logger.info("%d task(s) were interrupted", len(records))

    def recover_repo(self, repo_id: str, handler: RepoHandler) -> None:
        """Repair the conversations of a repo's interrupted tasks.

        Call before the repo's listeners start: a new message could
        otherwise resume a conversation before it is repaired.  Does
        nothing if the repo has none left.  Errors are logged, never
        raised.

        Args:
            repo_id: Repository identifier.
            handler: The repo's handler.
        """
        for record in self._unrecovered.pop(repo_id, []):
            try:
                self._recover(record, handler)
            except Exception:
                logger.exception(
                    "Failed to recover interrupted task %s", record.task_id
                )
                if _expired(record):
                    self._journal.remove(record.task_id)

    def send(self, repo_id: str) -> None:
        """Send a repo's notices, if any, in the background.

        Call once the repo is among the handlers and has started.
        """
        records = self._ready.pop(repo_id, None)
        if not records:
            return
        thread = threading.Thread(
            target=self._run,
            args=(records,),
            daemon=True,
            name="InterruptionNotifier",
        )
        self._threads.append(thread)
        thread.start()

    def stop(self) -> None:
        """Give a notice being sent a moment to finish.

        Cutting it off would send it again after the next start.  The
        shutdown event must be set.  Unsent notices stay in the journal.
        """
        deadline = time.monotonic() + _STOP_TIMEOUT
        for thread in self._threads:
            join_if_started(thread, timeout=max(0, deadline - time.monotonic()))

    def _recover(self, record: TaskRecord, handler: RepoHandler) -> None:
        """Decide what to tell the user of one interrupted task, if any."""
        if record.notice is None:
            resumable = False
            if record.started and record.conversation_id:
                resumable = record_interrupted_reply(
                    handler.conversation_manager.get_conversation_dir(
                        record.conversation_id
                    ),
                    record.conversation_id,
                )
            if record.scheduled and not resumable:
                # Nobody is waiting for it, and like a run missed while
                # the gateway was down, it is not caught up.
                self._journal.remove(record.task_id)
                return
            notice = INTERRUPTED_NOTICE if resumable else NOT_STARTED_NOTICE
            record = self._journal.set_notice(record, notice)
        self._ready.setdefault(record.repo_id, []).append(record)

    def _run(self, pending: list[TaskRecord]) -> None:
        """Send the notices, retrying those that fail."""
        delay = _RETRY_BASE_DELAY
        while True:
            unsent: list[TaskRecord] = []
            for record in pending:
                if self._shutdown_event.is_set():
                    return
                if not self._notify(record):
                    unsent.append(record)
            pending = unsent
            if not pending or self._shutdown_event.wait(delay):
                return
            delay = min(delay * 2, _RETRY_MAX_DELAY)

    def _notify(self, record: TaskRecord) -> bool:
        """Try to send one notice.

        Returns:
            Whether the record is dealt with, and out of the journal.
        """
        try:
            done = self._send(record)
        except Exception as e:
            logger.warning(
                "Repo '%s': failed to send interruption notice for task %s: %s",
                record.repo_id,
                record.task_id,
                e,
            )
            done = False
        if not done and _expired(record):
            logger.error(
                "Repo '%s': giving up on interruption notice for task %s",
                record.repo_id,
                record.task_id,
            )
            done = True
        if done:
            self._journal.remove(record.task_id)
        return done

    def _send(self, record: TaskRecord) -> bool:
        """Send one notice.

        Returns:
            False to try again later; True if sent, or if nothing is to
            be sent.
        """
        handler = self._repo_handlers.get(record.repo_id)
        if handler is None:
            return False  # Being reloaded, or removed but may be back
        adapter = handler.adapters.get(record.channel)
        if adapter is None:
            logger.warning(
                "Repo '%s': no %s channel any more to send the interruption "
                "notice for task %s",
                record.repo_id,
                record.channel,
                record.task_id,
            )
            return True

        conversation_id = record.conversation_id
        if record.reply_context is not None:
            parsed = adapter.load_reply_context(record.reply_context)
        else:
            assert record.raw_message is not None
            if not _connected(adapter):
                # Authentication needs the network (DNS, the Slack API);
                # failing for lack of it would look like a forgery.
                return False
            try:
                parsed = adapter.authenticate_and_parse(
                    adapter.load_raw(record.raw_message)
                )
            except AuthenticationError:
                return True  # Logged by the adapter; gets no answer
            conversation_id = parsed.conversation_id

        assert record.notice is not None
        adapter.send_notice(parsed, conversation_id, record.notice)
        logger.info(
            "Repo '%s': told %s that task %s was interrupted",
            record.repo_id,
            parsed.sender,
            record.task_id,
        )
        return True


def _expired(record: TaskRecord) -> bool:
    return time.time() - record.recorded_at > _GIVE_UP_AGE


def _connected(adapter: ChannelAdapter) -> bool:
    return adapter.listener.status.health is ChannelHealth.CONNECTED
