# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""On-disk journal of unfinished tasks.

Every accepted message, and every scheduled run, has a file here until
its outcome has reached the user.  Whatever the journal holds when the
gateway starts was interrupted: by a shutdown, a crash, or a power cut.
See ``interruption`` for what happens to those.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

from airut._files import TEMP_SUFFIX, sync_directory, write_durably
from airut._json_types import JsonDict


logger = logging.getLogger(__name__)

_RECORD_SUFFIX = ".json"


@dataclass(frozen=True)
class TaskRecord:
    """What is needed to tell a user that their task was interrupted.

    Exactly one of ``raw_message`` and ``reply_context`` is set: the
    sender of a message that has not been authenticated yet must be,
    before anything is sent to them.

    Attributes:
        task_id: Tracker task ID.
        repo_id: Repository the task belongs to.
        channel: Channel type to reply through (e.g. ``"email"``).
        raw_message: The message as received, from
            ``ChannelAdapter.dump_raw``, until it is authenticated.
        reply_context: Where to reply, from
            ``ChannelAdapter.dump_reply_context``.
        conversation_id: The task's conversation, once it has one.
        started: Whether the agent was started on the task.
        scheduled: Whether this is a scheduled run rather than a message.
        notice: Text to send the user, once decided after a restart.
        recorded_at: When the task was accepted (epoch seconds).
    """

    task_id: str
    repo_id: str
    channel: str
    raw_message: JsonDict | None = None
    reply_context: JsonDict | None = None
    conversation_id: str | None = None
    started: bool = False
    scheduled: bool = False
    notice: str | None = None
    recorded_at: float = field(default_factory=time.time)


class TaskJournal:
    """Durable set of ``TaskRecord``s, one file per task.

    Failing to write the journal never fails the task: the error is
    logged, and at worst the user is not told of an interruption.

    Thread-safe.
    """

    def __init__(self, directory: Path) -> None:
        """Initialize the journal without touching the disk.

        Args:
            directory: Where the records are kept (created if missing).
        """
        self._directory = directory
        self._records: dict[str, TaskRecord] = {}
        self._lock = threading.Lock()

    def load(self) -> list[TaskRecord]:
        """Read the records a previous gateway process left behind.

        Call once, before any task is recorded.  Files that cannot be
        understood are deleted, and those that cannot be read skipped.

        Returns:
            The records, oldest first.

        Raises:
            OSError: If the directory cannot be read.
        """
        with self._lock:
            for path in self._directory.glob(f"*{TEMP_SUFFIX}"):
                path.unlink(missing_ok=True)
            for path in self._directory.glob(f"*{_RECORD_SUFFIX}"):
                try:
                    record = TaskRecord(**json.loads(path.read_text()))
                except (ValueError, TypeError) as e:
                    logger.warning(
                        "Deleting unreadable task record %s (%s)",
                        path.name,
                        type(e).__name__,
                    )
                    path.unlink(missing_ok=True)
                    continue
                except OSError as e:
                    logger.error(
                        "Failed to read task record %s: %s", path.name, e
                    )
                    continue
                self._records[record.task_id] = record
            return sorted(self._records.values(), key=lambda r: r.recorded_at)

    def add(self, record: TaskRecord) -> None:
        """Record an unfinished task."""
        with self._lock:
            self._records[record.task_id] = record
            self._write(record)

    def set_authenticated(
        self,
        task_id: str,
        reply_context: JsonDict,
        conversation_id: str | None,
    ) -> None:
        """Replace a task's raw message with where to reply to it.

        Args:
            task_id: Tracker task ID.
            reply_context: From ``ChannelAdapter.dump_reply_context``.
            conversation_id: Conversation the message belongs to, if any.
        """
        self._update(
            task_id,
            lambda r: replace(
                r,
                raw_message=None,
                reply_context=reply_context,
                conversation_id=conversation_id,
            ),
        )

    def set_conversation(self, task_id: str, conversation_id: str) -> None:
        """Record the conversation created for a task."""
        self._update(
            task_id, lambda r: replace(r, conversation_id=conversation_id)
        )

    def set_started(self, task_id: str) -> None:
        """Record that the agent is being started on a task."""
        self._update(task_id, lambda r: replace(r, started=True))

    def set_notice(self, record: TaskRecord, notice: str) -> TaskRecord:
        """Record the text to send about an interrupted task.

        Returns:
            The updated record.
        """
        record = replace(record, notice=notice)
        self.add(record)
        return record

    def remove(self, task_id: str) -> None:
        """Forget a finished task.  Unknown tasks are ignored."""
        with self._lock:
            if self._records.pop(task_id, None) is None:
                return
            try:
                self._path(task_id).unlink(missing_ok=True)
                sync_directory(self._directory)
            except OSError as e:
                logger.warning("Failed to remove task record: %s", e)

    def _update(
        self, task_id: str, change: Callable[[TaskRecord], TaskRecord]
    ) -> None:
        """Apply *change* to a task's record.  Unknown tasks are ignored."""
        with self._lock:
            record = self._records.get(task_id)
            if record is None:
                return
            record = self._records[task_id] = change(record)
            self._write(record)

    def _write(self, record: TaskRecord) -> None:
        """Write a record's file, logging failure."""
        try:
            self._directory.mkdir(parents=True, exist_ok=True)
            write_durably(
                self._path(record.task_id), json.dumps(asdict(record))
            )
        except OSError as e:
            logger.warning("Failed to write task record: %s", e)

    def _path(self, task_id: str) -> Path:
        return self._directory / f"{task_id}{_RECORD_SUFFIX}"
