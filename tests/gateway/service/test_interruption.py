# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Tests for recovering tasks a restart interrupted."""

import json
import threading
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from airut.conversation import ConversationStore, ReplySummary
from airut.gateway.channel import (
    AuthenticationError,
    ChannelHealth,
    ChannelSendError,
    ChannelStatus,
)
from airut.gateway.service.interruption import (
    INTERRUPTED_NOTICE,
    NOT_STARTED_NOTICE,
    InterruptionNotifier,
)
from airut.gateway.service.task_journal import TaskJournal, TaskRecord
from airut.sandbox import EventLog


CONV_ID = "abc12345"


class _Gateway:
    """A gateway starting up with a journal left by the previous one."""

    def __init__(self, tmp_path: Path) -> None:
        self.directory = tmp_path / "tasks"
        self.conversation_dir = tmp_path / CONV_ID
        self.conversation_dir.mkdir()
        self.store = ConversationStore(self.conversation_dir)
        self.adapter = MagicMock()
        self.adapter.listener.status = ChannelStatus(ChannelHealth.CONNECTED)
        self.handler = MagicMock(adapters={"email": self.adapter})
        manager = self.handler.conversation_manager
        manager.get_conversation_dir.return_value = self.conversation_dir
        self.handlers = {"test": self.handler}
        self.shutdown = MagicMock(spec=threading.Event)
        self.shutdown.is_set.return_value = False
        self.shutdown.wait.return_value = False

    def left_behind(self, **fields: object) -> None:
        """Leave a task record behind."""
        record = TaskRecord(
            task_id="t1",
            repo_id="test",
            channel="email",
            reply_context={"to": "user@example.com"},
            conversation_id=CONV_ID,
        )
        TaskJournal(self.directory).add(replace(record, **fields))

    def running(self, *events: dict[str, str]) -> None:
        """Leave a conversation behind as a running task has it."""
        self.store.set_pending_request(CONV_ID, "Do it")
        log = EventLog(self.conversation_dir)
        log.start_new_reply()
        with log.file_path.open("a") as f:
            f.writelines(json.dumps(event) + "\n" for event in events)
        transcripts = self.conversation_dir / "claude/projects/-workspace"
        transcripts.mkdir(parents=True)
        (transcripts / "sess-1.jsonl").write_text("{}\n")

    def restart(self) -> InterruptionNotifier:
        """Recover and send notices, to the end."""
        notifier = InterruptionNotifier(
            TaskJournal(self.directory), self.handlers, self.shutdown
        )
        notifier.load()
        for repo_id, handler in self.handlers.items():
            notifier.recover_repo(repo_id, handler)
        for repo_id in self.handlers:
            notifier.send(repo_id)
        notifier.stop()
        return notifier

    def notices(self) -> list[str]:
        """Return the texts sent so far."""
        return [c.args[2] for c in self.adapter.send_notice.call_args_list]

    def journal(self) -> list[TaskRecord]:
        """Return the records still on disk."""
        return TaskJournal(self.directory).load()


@pytest.fixture
def gateway(tmp_path: Path) -> _Gateway:
    return _Gateway(tmp_path)


_INIT = {"type": "system", "subtype": "init", "session_id": "sess-1"}


def test_running_task_can_be_resumed(gateway: _Gateway) -> None:
    """The session is recovered from the event log after a crash."""
    gateway.left_behind(started=True)
    gateway.running(_INIT)

    gateway.restart()

    assert gateway.notices() == [INTERRUPTED_NOTICE]
    assert gateway.adapter.send_notice.call_args.args[1] == CONV_ID
    assert gateway.store.get_session_id_for_resume() == "sess-1"
    metadata = gateway.store.load()
    assert metadata is not None
    assert metadata.pending_request_text is None
    (reply,) = metadata.replies
    assert reply.request_text == "Do it"
    assert reply.response_text == INTERRUPTED_NOTICE
    assert reply.is_error
    assert gateway.journal() == []


def test_agent_that_never_saw_the_message(gateway: _Gateway) -> None:
    """Without a session there is nothing to continue from."""
    gateway.left_behind(started=True)
    gateway.running()

    gateway.restart()

    assert gateway.notices() == [NOT_STARTED_NOTICE]
    metadata = gateway.store.load()
    assert metadata is not None
    assert metadata.pending_request_text is None


def test_session_without_transcript(gateway: _Gateway) -> None:
    """Resuming it would fail, now and for every later message."""
    gateway.left_behind(started=True)
    gateway.running({**_INIT, "session_id": "sess-2"})

    gateway.restart()

    assert gateway.notices() == [NOT_STARTED_NOTICE]
    assert gateway.store.get_session_id_for_resume() is None


@pytest.mark.parametrize(
    ("session_id", "notice"),
    [("sess-1", INTERRUPTED_NOTICE), ("", NOT_STARTED_NOTICE)],
)
def test_reply_already_recorded(
    gateway: _Gateway, session_id: str, notice: str
) -> None:
    """A reply recorded before the restart is not recorded again."""
    gateway.left_behind(started=True)
    reply = ReplySummary(
        session_id=session_id,
        timestamp="",
        duration_ms=0,
        total_cost_usd=0.0,
        num_turns=0,
        is_error=False,
    )
    gateway.store.add_reply(CONV_ID, reply)

    gateway.restart()

    assert gateway.notices() == [notice]
    metadata = gateway.store.load()
    assert metadata is not None
    assert len(metadata.replies) == 1


def test_lost_conversation(gateway: _Gateway) -> None:
    gateway.left_behind(started=True)
    gateway.restart()
    assert gateway.notices() == [NOT_STARTED_NOTICE]


def test_queued_message(gateway: _Gateway) -> None:
    """A follow-up waiting for its turn leaves the conversation alone."""
    gateway.left_behind()
    gateway.running(_INIT)

    gateway.restart()

    assert gateway.notices() == [NOT_STARTED_NOTICE]
    metadata = gateway.store.load()
    assert metadata is not None
    assert metadata.pending_request_text == "Do it"


class TestUnauthenticatedMessage:
    """Messages cut off before their sender was authenticated."""

    @pytest.fixture(autouse=True)
    def _left_behind(self, gateway: _Gateway) -> None:
        gateway.left_behind(
            raw_message={"email": "x"},
            reply_context=None,
            conversation_id=None,
        )

    def test_sender_is_authenticated_first(self, gateway: _Gateway) -> None:
        parsed = MagicMock(conversation_id="def67890")
        gateway.adapter.authenticate_and_parse.return_value = parsed

        gateway.restart()

        gateway.adapter.load_raw.assert_called_once_with({"email": "x"})
        gateway.adapter.send_notice.assert_called_once_with(
            parsed, "def67890", NOT_STARTED_NOTICE
        )

    def test_unauthorized_sender_gets_nothing(self, gateway: _Gateway) -> None:
        gateway.adapter.authenticate_and_parse.side_effect = (
            AuthenticationError(reason="sender not authorized")
        )

        gateway.restart()

        gateway.adapter.send_notice.assert_not_called()
        assert gateway.journal() == []

    def test_waits_for_the_channel(self, gateway: _Gateway) -> None:
        """Not authenticated, and so not rejected, while disconnected."""
        gateway.adapter.listener.status = ChannelStatus(ChannelHealth.DEGRADED)

        def connect(delay: float) -> bool:
            gateway.adapter.authenticate_and_parse.assert_not_called()
            gateway.adapter.listener.status = ChannelStatus(
                ChannelHealth.CONNECTED
            )
            return False

        gateway.shutdown.wait.side_effect = connect

        gateway.restart()

        gateway.adapter.send_notice.assert_called_once()


class TestScheduledRun:
    """Scheduled runs are not caught up, so most need no notice."""

    def test_running(self, gateway: _Gateway) -> None:
        gateway.left_behind(started=True, scheduled=True)
        gateway.running(_INIT)
        gateway.restart()
        assert gateway.notices() == [INTERRUPTED_NOTICE]

    def test_not_started(self, gateway: _Gateway) -> None:
        gateway.left_behind(scheduled=True)
        gateway.restart()
        assert gateway.notices() == []
        assert gateway.journal() == []


class TestRetry:
    """Notices that cannot be sent at once."""

    def test_backs_off_until_sent(self, gateway: _Gateway) -> None:
        gateway.left_behind(recorded_at=time.time())
        failures = [ChannelSendError("down")] * 12
        gateway.adapter.send_notice.side_effect = [*failures, None]

        gateway.restart()

        delays = [c.args[0] for c in gateway.shutdown.wait.call_args_list]
        assert delays[:3] == [10, 20, 40]
        assert delays[-1] == 3600
        assert gateway.adapter.send_notice.call_count == 13
        assert gateway.journal() == []

    def test_gives_up_on_old_records(self, gateway: _Gateway) -> None:
        """After at least one attempt, however old the record."""
        gateway.left_behind(recorded_at=0.0)
        gateway.adapter.send_notice.side_effect = ChannelSendError("down")

        gateway.restart()

        gateway.adapter.send_notice.assert_called_once()
        assert gateway.journal() == []

    def test_unsent_notice_is_sent_after_next_restart(
        self, gateway: _Gateway
    ) -> None:
        """With the same text: the conversation is not recovered twice."""
        gateway.left_behind(started=True, recorded_at=time.time())
        gateway.running()
        gateway.adapter.send_notice.side_effect = ChannelSendError("down")
        gateway.shutdown.wait.return_value = True
        gateway.restart()
        gateway.adapter.send_notice.side_effect = None
        gateway.adapter.send_notice.reset_mock()

        gateway.restart()

        assert gateway.notices() == [NOT_STARTED_NOTICE]
        metadata = gateway.store.load()
        assert metadata is not None
        assert len(metadata.replies) == 1

    def test_stops_between_notices(self, gateway: _Gateway) -> None:
        gateway.left_behind()
        gateway.shutdown.is_set.return_value = True
        gateway.restart()
        assert gateway.notices() == []
        assert len(gateway.journal()) == 1


class TestConfigChanged:
    """The repo or channel is not there any more."""

    def test_channel_removed(self, gateway: _Gateway) -> None:
        gateway.left_behind()
        gateway.handler.adapters = {}
        gateway.restart()
        assert gateway.journal() == []

    def test_repo_missing_keeps_recent_records(self, gateway: _Gateway) -> None:
        """It may just have failed to initialize this time."""
        gateway.left_behind(recorded_at=time.time())
        gateway.handlers.clear()
        gateway.restart()
        assert len(gateway.journal()) == 1

    def test_repo_missing_drops_old_records(self, gateway: _Gateway) -> None:
        gateway.left_behind(recorded_at=0.0)
        gateway.handlers.clear()
        gateway.restart()
        assert gateway.journal() == []

    def test_repo_added_later(self, gateway: _Gateway) -> None:
        """By a config reload, after failing to initialize at startup."""
        gateway.left_behind(started=True, recorded_at=time.time())
        gateway.running(_INIT)
        gateway.handlers.clear()
        notifier = gateway.restart()
        assert gateway.notices() == []

        notifier.recover_repo("test", gateway.handler)
        assert gateway.store.get_session_id_for_resume() == "sess-1"
        notifier.send("other")  # While this one still fails to start
        notifier.stop()
        assert gateway.notices() == []
        assert len(gateway.journal()) == 1

        gateway.handlers["test"] = gateway.handler
        notifier.send("test")
        notifier.stop()

        assert gateway.notices() == [INTERRUPTED_NOTICE]
        assert gateway.journal() == []

    def test_repo_being_reloaded(self, gateway: _Gateway) -> None:
        """Its handler is briefly gone; the notice is sent after that."""
        gateway.left_behind(recorded_at=time.time())
        notifier = InterruptionNotifier(
            TaskJournal(gateway.directory), gateway.handlers, gateway.shutdown
        )
        notifier.load()
        notifier.recover_repo("test", gateway.handlers.pop("test"))

        def reloaded(delay: float) -> bool:
            gateway.handlers["test"] = gateway.handler
            return False

        gateway.shutdown.wait.side_effect = reloaded
        notifier.send("test")
        notifier.stop()

        assert gateway.notices() == [NOT_STARTED_NOTICE]


class TestStartupNeverFails:
    """Recovery problems must not keep the gateway down."""

    def test_unreadable_journal(self, gateway: _Gateway, caplog) -> None:
        with patch.object(TaskJournal, "load", side_effect=OSError("I/O")):
            gateway.restart()
        assert "Failed to read the task journal" in caplog.text

    @pytest.mark.parametrize(("age_days", "kept"), [(0, 1), (8, 0)])
    def test_broken_conversation(
        self, gateway: _Gateway, caplog, age_days: int, kept: int
    ) -> None:
        """Tried again at the next start, but not forever."""
        recorded_at = time.time() - age_days * 24 * 3600
        gateway.left_behind(started=True, recorded_at=recorded_at)
        manager = gateway.handler.conversation_manager
        manager.get_conversation_dir.side_effect = OSError("I/O")
        gateway.restart()
        assert "Failed to recover interrupted task t1" in caplog.text
        assert len(gateway.journal()) == kept


def test_stop_waits_once_for_all_repos(gateway: _Gateway) -> None:
    """Mail servers that hang must not use up the time to shut down."""
    gateway.left_behind()
    gateway.left_behind(task_id="t2", repo_id="other")
    gateway.handlers["other"] = gateway.handler
    clock = 100.0
    timeouts: list[float] = []

    def hang(thread: threading.Thread, *, timeout: float) -> None:
        nonlocal clock
        timeouts.append(timeout)
        clock += timeout

    module = "airut.gateway.service.interruption"
    with (
        patch(f"{module}.time.monotonic", side_effect=lambda: clock),
        patch(f"{module}.join_if_started", side_effect=hang),
        patch(f"{module}.threading.Thread"),
    ):
        gateway.restart()

    assert timeouts == [10, 0]
