# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Tests for gateway module (GatewayService orchestration)."""

import os
import signal
import threading
import time
import types
from pathlib import Path
from unittest.mock import MagicMock, call, patch

import pytest

from airut.gateway.channel import (
    AuthenticationError,
    ParsedMessage,
    TaskPhase,
)
from airut.gateway.service import GatewayService, main
from airut.gateway.service.gateway import _IDLE_WAKE_SECONDS, PendingMessage
from airut.gateway.service.worker_pool import WorkerPool

from .conftest import (
    interrupt_idle,
    make_message,
    make_service,
    update_global,
    update_repo,
)


class TestGatewayServiceInit:
    def test_init_sets_running(self, email_config, tmp_path: Path) -> None:
        svc, _ = make_service(email_config, tmp_path)
        assert svc._running is True

    def test_init_pool_not_running(self, email_config, tmp_path: Path) -> None:
        svc, _ = make_service(email_config, tmp_path)
        assert not svc._pool.running

    def test_init_repo_root_default(self, email_config) -> None:
        """When repo_root=None, auto-detect from __file__."""
        from airut.gateway.config import GlobalConfig, ServerConfig

        global_config = GlobalConfig(dashboard_enabled=False)
        server_config = ServerConfig(
            global_config=global_config, repos={"test": email_config}
        )

        with (
            patch("airut.gateway.service.repo_handler.create_adapters"),
            patch("airut.gateway.service.repo_handler.ConversationManager"),
            patch("airut.gateway.service.gateway.capture_version_info") as mv,
            patch("airut.gateway.service.gateway.TaskTracker"),
            patch("airut.gateway.service.gateway.Sandbox"),
            patch(
                "airut.gateway.service.gateway.get_system_resolver",
                return_value="127.0.0.53",
            ),
        ):
            mv.return_value = (MagicMock(git_sha="x"), MagicMock())
            svc = GatewayService(server_config, repo_root=None)
            # repo_root should be auto-detected
            assert svc.repo_root is not None

    def test_init_custom_egress_network(
        self, email_config, tmp_path: Path
    ) -> None:
        """Custom egress_network is passed to Sandbox."""
        from airut.gateway.config import GlobalConfig, ServerConfig

        global_config = GlobalConfig(dashboard_enabled=False)
        server_config = ServerConfig(
            global_config=global_config, repos={"test": email_config}
        )

        with (
            patch("airut.gateway.service.repo_handler.create_adapters"),
            patch("airut.gateway.service.repo_handler.ConversationManager"),
            patch("airut.gateway.service.gateway.capture_version_info") as mv,
            patch("airut.gateway.service.gateway.TaskTracker"),
            patch("airut.gateway.service.gateway.Sandbox") as mock_sandbox,
            patch(
                "airut.gateway.service.gateway.get_system_resolver",
                return_value="127.0.0.53",
            ),
        ):
            mv.return_value = (MagicMock(git_sha="x"), MagicMock())
            GatewayService(
                server_config,
                repo_root=tmp_path,
                egress_network="custom-egress-net",
            )
            # Sandbox should receive custom egress_network
            assert (
                mock_sandbox.call_args.kwargs["egress_network"]
                == "custom-egress-net"
            )


class TestSubmitMessage:
    def test_no_pool(self, email_config, tmp_path: Path) -> None:
        """A message that cannot be submitted completes its task."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        msg = make_message()
        adapter = handler.adapters["email"]
        assert svc.submit_message(msg, handler, adapter) is False

        task_id = svc.tracker.add_task.call_args[0][0]
        # complete_task() needs the task past QUEUED.
        svc.tracker.set_authenticating.assert_called_once_with(task_id)
        svc.tracker.complete_task.assert_called_once_with(
            task_id,
            CompletionReason.INTERNAL_ERROR,
            "executor pool not running",
        )

    def test_after_stop(self, email_config, tmp_path: Path) -> None:
        """A message arriving after stop() completes its task."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        svc._pool.start(1)
        svc.stop()

        msg = make_message()
        adapter = handler.adapters["email"]
        assert svc.submit_message(msg, handler, adapter) is False
        svc.tracker.complete_task.assert_called_once_with(
            svc.tracker.add_task.call_args[0][0],
            CompletionReason.INTERNAL_ERROR,
            "executor pool not running",
        )

    def test_submits_successfully(self, email_config, tmp_path: Path) -> None:
        svc, handler = make_service(email_config, tmp_path)
        svc._pool = MagicMock(spec=WorkerPool)

        msg = make_message()
        adapter = handler.adapters["email"]
        result = svc.submit_message(msg, handler, adapter)
        assert result is True
        task_id = svc.tracker.add_task.call_args[0][0]
        svc._pool.submit.assert_called_once_with(
            svc._process_message_worker, msg, task_id, handler, adapter
        )

    def test_task_id_starts_with_new(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        svc._pool = MagicMock(spec=WorkerPool)

        msg = make_message()
        adapter = handler.adapters["email"]
        svc.submit_message(msg, handler, adapter)
        task_id = svc.tracker.add_task.call_args[0][0]
        assert len(task_id) == 12  # uuid4().hex[:12]


class TestGetConversationLock:
    def test_creates_new_lock(self, email_config, tmp_path: Path) -> None:
        svc, _ = make_service(email_config, tmp_path)
        lock = svc._get_conversation_lock("conv1")
        assert isinstance(lock, threading.Lock)

    def test_returns_same_lock(self, email_config, tmp_path: Path) -> None:
        svc, _ = make_service(email_config, tmp_path)
        lock1 = svc._get_conversation_lock("conv1")
        lock2 = svc._get_conversation_lock("conv1")
        assert lock1 is lock2


class TestProcessMessageWorker:
    def test_auth_failure_completes_task(
        self, email_config, tmp_path: Path
    ) -> None:
        """When authenticate_and_parse raises, task is marked failed."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        msg = make_message()
        handler.adapters[
            "email"
        ].authenticate_and_parse.side_effect = AuthenticationError(
            sender="bad@evil.com", reason="not authorized"
        )

        svc._process_message_worker(
            msg, "task-1", handler, handler.adapters["email"]
        )

        svc.tracker.set_authenticating.assert_called_once_with("task-1")
        svc.tracker.complete_task.assert_called_once_with(
            "task-1", CompletionReason.AUTH_FAILED, "not authorized"
        )

    def test_queues_active_conversation(
        self, email_config, tmp_path: Path
    ) -> None:
        """Duplicate message for active conversation is queued as pending."""
        svc, handler = make_service(email_config, tmp_path)
        mock_parsed = MagicMock(
            conversation_id="aabb1122",
            display_title="Test",
            sender="user@test.local",
        )
        handler.adapters[
            "email"
        ].authenticate_and_parse.return_value = mock_parsed
        svc.tracker.has_active_task.return_value = True

        msg = make_message()
        svc._process_message_worker(
            msg, "task-1", handler, handler.adapters["email"]
        )

        # Should queue as a single pending entry.
        svc.tracker.set_pending.assert_called_once()
        # Task should NOT be completed (stays PENDING until drained)
        svc.tracker.complete_task.assert_not_called()
        # A single pending entry now exists for the conversation.
        assert "aabb1122" in svc._pending_messages

    def test_coalesces_into_existing_pending(
        self, email_config, tmp_path: Path
    ) -> None:
        """A second message coalesces into the already-pending one."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)

        existing_parsed = ParsedMessage(
            sender="first@test.local",
            body="first body",
            conversation_id="aabb1122",
            model_hint=None,
            received_at=1000.0,
        )
        existing = PendingMessage(
            parsed=existing_parsed,
            task_id="pending-1",
            repo_handler=handler,
            adapter=handler.adapters["email"],
        )
        svc._pending_messages["aabb1122"] = existing

        second = ParsedMessage(
            sender="second@test.local",
            body="second body",
            conversation_id="aabb1122",
            model_hint=None,
            display_title="Second",
        )
        handler.adapters["email"].authenticate_and_parse.return_value = second
        svc.tracker.has_active_task.return_value = True

        msg = make_message()
        svc._process_message_worker(
            msg, "task-2", handler, handler.adapters["email"]
        )

        # No new pending entry — the existing one is reused.
        assert svc._pending_messages["aabb1122"] is existing
        svc.tracker.set_pending.assert_not_called()
        # Coalesced task completes with COALESCED, detail = survivor id.
        svc.tracker.complete_task.assert_called_once_with(
            "task-2", CompletionReason.COALESCED, "pending-1"
        )
        # The survivor now carries both messages in arrival order.
        entries = existing.parsed.coalesced_entries
        assert [sender for sender, _, _ in entries] == [
            "first@test.local",
            "second@test.local",
        ]
        assert [body for _, _, body in entries] == [
            "first body",
            "second body",
        ]
        # The first entry's timestamp is the original message's receipt
        # time (ParsedMessage.received_at), not the merge time.
        assert entries[0][1] == 1000.0
        # The survivor's display title tracks the latest message.
        svc.tracker.update_task_display_title.assert_called_with(
            "pending-1", "Second"
        )

    def test_coalescing_updates_the_journal(
        self, email_config, tmp_path: Path
    ) -> None:
        """One record, covering the whole burst, is left for the restart."""
        svc, handler = make_service(email_config, tmp_path)
        adapter = handler.adapters["email"]
        survivor = MagicMock(conversation_id="aabb1122")
        svc._pending_messages["aabb1122"] = PendingMessage(
            parsed=survivor,
            task_id="pending-1",
            repo_handler=handler,
            adapter=adapter,
        )
        adapter.authenticate_and_parse.return_value = MagicMock(
            conversation_id="aabb1122"
        )
        svc.tracker.has_active_task.return_value = True

        svc._process_message_worker(make_message(), "task-2", handler, adapter)

        svc.task_journal.set_authenticated.assert_called_with(
            "pending-1", adapter.dump_reply_context.return_value, "aabb1122"
        )
        adapter.dump_reply_context.assert_called_with(survivor)
        svc.task_journal.remove.assert_called_once_with("task-2")

    @pytest.mark.parametrize("stopping", [True, False])
    def test_authentication_failing_while_stopping(
        self, email_config, tmp_path: Path, stopping: bool
    ) -> None:
        """Without a network even a genuine message fails it."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        adapter = handler.adapters["email"]
        adapter.authenticate_and_parse.side_effect = AuthenticationError(
            sender="user@example.com", reason="sender authentication failed"
        )
        svc._stopped = stopping

        svc._process_message_worker(make_message(), "t1", handler, adapter)

        svc.tracker.complete_task.assert_called_once_with(
            "t1",
            CompletionReason.INTERRUPTED
            if stopping
            else CompletionReason.AUTH_FAILED,
            "sender authentication failed",
        )
        assert svc.task_journal.remove.called is not stopping

    def test_message_arriving_after_shutdown_stays_in_journal(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        with patch.object(svc._pool, "submit", return_value=None):
            assert not svc.submit_message(
                make_message(), handler, handler.adapters["email"]
            )
        svc.task_journal.add.assert_called_once()
        svc.task_journal.remove.assert_not_called()

    def test_interrupted_tasks_are_recovered_before_new_ones_arrive(
        self, email_config, tmp_path: Path
    ) -> None:
        """Else new tasks' records would pass for interrupted ones."""
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)
        interrupt_idle(svc)
        steps = MagicMock()
        svc._interruption_notifier = steps.notifier
        handler.start_listener = steps.start_listener

        with patch("airut.gateway.service.gateway.Scheduler", steps.scheduler):
            svc.start()
            svc.stop()

        names = [c[0] for c in steps.mock_calls]
        order = [
            "notifier.load",
            "notifier.recover_repo",
            "start_listener",
            "scheduler",
            "notifier.send",
            "notifier.stop",
        ]
        assert [n for n in names if n in order] == order
        steps.notifier.send.assert_called_once_with("test")

    def test_interrupted_task_has_no_outcome_yet(
        self, email_config, tmp_path: Path
    ) -> None:
        """It stays in the journal, and its follow-up is not run."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        adapter = handler.adapters["email"]
        svc._stopped = True

        with (
            patch(
                "airut.gateway.service.gateway.process_message",
                side_effect=RuntimeError("killed"),
            ),
            patch.object(svc, "_drain_pending") as mock_drain,
        ):
            svc._execute_and_complete(
                MagicMock(conversation_id="aabb1122"), "t1", handler, adapter
            )

        svc.tracker.complete_task.assert_called_once_with(
            "t1", CompletionReason.INTERRUPTED, ""
        )
        svc.task_journal.remove.assert_not_called()
        mock_drain.assert_not_called()
        adapter.report_phase.assert_not_called()

    def test_unexpected_error_after_conv_id_drains_pending(
        self, email_config, tmp_path: Path
    ) -> None:
        """An error raised after conv_id is assigned still drains pending.

        The finally block completes the failed task and drains any
        messages queued behind the conversation so they are not stranded.
        """
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        mock_parsed = MagicMock(
            conversation_id="aabb1122",
            display_title="Test",
            sender="user@test.local",
        )
        handler.adapters[
            "email"
        ].authenticate_and_parse.return_value = mock_parsed
        # Fail inside the queueing block, after conv_id is assigned.
        svc.tracker.has_active_task.side_effect = RuntimeError("boom")

        with patch.object(svc, "_drain_pending") as mock_drain:
            svc._process_message_worker(
                make_message(), "task-err", handler, handler.adapters["email"]
            )

        svc.tracker.complete_task.assert_called_once_with(
            "task-err", CompletionReason.INTERNAL_ERROR, ""
        )
        mock_drain.assert_called_once_with("aabb1122")

    def test_new_conversation(self, email_config, tmp_path: Path) -> None:
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.conversation_manager.exists.return_value = False
        mock_parsed = MagicMock(conversation_id=None)
        handler.adapters[
            "email"
        ].authenticate_and_parse.return_value = mock_parsed
        svc.tracker.has_active_task.return_value = False

        msg = make_message()
        with patch(
            "airut.gateway.service.gateway.process_message",
            return_value=(CompletionReason.SUCCESS, "conv1"),
        ):
            svc._process_message_worker(
                msg, "new-123", handler, handler.adapters["email"]
            )
        svc.tracker.set_authenticating.assert_called_once_with("new-123")
        svc.tracker.set_executing.assert_called_once()
        svc.tracker.complete_task.assert_called_once_with(
            "new-123", CompletionReason.SUCCESS, ""
        )
        # Success surfaces the COMPLETED phase so channels swap their ack.
        handler.adapters["email"].report_phase.assert_called_once_with(
            mock_parsed, TaskPhase.COMPLETED
        )

    def test_existing_conversation_uses_lock(
        self, email_config, tmp_path: Path
    ) -> None:
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.conversation_manager.exists.return_value = True
        mock_parsed = MagicMock(conversation_id="aabb1122")
        handler.adapters[
            "email"
        ].authenticate_and_parse.return_value = mock_parsed
        svc.tracker.has_active_task.return_value = False

        msg = make_message()
        with patch(
            "airut.gateway.service.gateway.process_message",
            return_value=(CompletionReason.SUCCESS, "conv1"),
        ):
            svc._process_message_worker(
                msg, "task-conv1", handler, handler.adapters["email"]
            )
        svc.tracker.complete_task.assert_called_once_with(
            "task-conv1", CompletionReason.SUCCESS, ""
        )

    def test_exception_marks_failed(self, email_config, tmp_path: Path) -> None:
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.conversation_manager.exists.return_value = False
        mock_parsed = MagicMock(conversation_id=None)
        handler.adapters[
            "email"
        ].authenticate_and_parse.return_value = mock_parsed
        svc.tracker.has_active_task.return_value = False

        msg = make_message()
        with patch(
            "airut.gateway.service.gateway.process_message",
            side_effect=RuntimeError("boom"),
        ):
            svc._process_message_worker(
                msg, "task1", handler, handler.adapters["email"]
            )
        svc.tracker.complete_task.assert_called_once_with(
            "task1", CompletionReason.INTERNAL_ERROR, ""
        )

    def test_uses_returned_conv_id(self, email_config, tmp_path: Path) -> None:
        """Task_id used for completion, not conv_id."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.conversation_manager.exists.return_value = False
        mock_parsed = MagicMock(conversation_id=None)
        handler.adapters[
            "email"
        ].authenticate_and_parse.return_value = mock_parsed
        svc.tracker.has_active_task.return_value = False

        msg = make_message()
        with patch(
            "airut.gateway.service.gateway.process_message",
            return_value=(CompletionReason.EXECUTION_FAILED, "real-conv-id"),
        ):
            svc._process_message_worker(
                msg, "temp-123", handler, handler.adapters["email"]
            )
        svc.tracker.complete_task.assert_called_once_with(
            "temp-123", CompletionReason.EXECUTION_FAILED, ""
        )
        # A non-success outcome surfaces the FAILED phase.
        handler.adapters["email"].report_phase.assert_called_once_with(
            mock_parsed, TaskPhase.FAILED
        )

    def test_none_conv_id_uses_task_id(
        self, email_config, tmp_path: Path
    ) -> None:
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.conversation_manager.exists.return_value = False
        mock_parsed = MagicMock(conversation_id=None)
        handler.adapters[
            "email"
        ].authenticate_and_parse.return_value = mock_parsed
        svc.tracker.has_active_task.return_value = False

        msg = make_message()
        with patch(
            "airut.gateway.service.gateway.process_message",
            return_value=(CompletionReason.EXECUTION_FAILED, None),
        ):
            svc._process_message_worker(
                msg, "task1", handler, handler.adapters["email"]
            )
        svc.tracker.complete_task.assert_called_once_with(
            "task1", CompletionReason.EXECUTION_FAILED, ""
        )

    def test_display_title_updated_after_auth(
        self, email_config, tmp_path: Path
    ) -> None:
        """Task display_title updates from '(authenticating)' after auth.

        Regression: d0bfb11 moved authentication to the worker thread and
        set all task titles to '(authenticating)' at submit time, but
        never updated the title after authentication completed. This
        caused all tasks in the dashboard to show '(authenticating)' forever.
        """
        from airut.dashboard.tracker import CompletionReason
        from airut.gateway.channel import ParsedMessage

        svc, handler = make_service(email_config, tmp_path)
        parsed = ParsedMessage(
            sender="user@example.com",
            body="Do something",
            conversation_id=None,
            model_hint=None,
            display_title="Fix the login bug",
            channel_context="",
        )
        handler.adapters["email"].authenticate_and_parse.return_value = parsed
        handler.conversation_manager.exists.return_value = False
        svc.tracker.has_active_task.return_value = False

        msg = make_message(subject="Fix the login bug")
        with patch(
            "airut.gateway.service.gateway.process_message",
            return_value=(CompletionReason.SUCCESS, "conv1"),
        ):
            svc._process_message_worker(
                msg, "new-abc", handler, handler.adapters["email"]
            )

        # The tracker should have been told to update the display_title
        # from "(authenticating)" to the real title and sender
        svc.tracker.update_task_display_title.assert_called_once_with(
            "new-abc",
            "Fix the login bug",
            sender="user@example.com",
            authenticated_sender="user@example.com",
        )

    def test_display_sender_used_for_dashboard_sender(
        self, email_config, tmp_path: Path
    ) -> None:
        """Dashboard sender uses the human-readable display_sender.

        Slack resolves the canonical user ID to a readable "Name <U123>"
        form via sender_display. The dashboard should show that readable
        identity, while authenticated_sender keeps the canonical trust
        anchor (the bare user ID).
        """
        from airut.dashboard.tracker import CompletionReason
        from airut.gateway.channel import ParsedMessage

        svc, handler = make_service(email_config, tmp_path)
        parsed = ParsedMessage(
            sender="U07ABC123",
            sender_display="Alice Anderson <U07ABC123>",
            body="Do something",
            conversation_id=None,
            model_hint=None,
            display_title="Fix the login bug",
            channel_context="",
        )
        handler.adapters["email"].authenticate_and_parse.return_value = parsed
        handler.conversation_manager.exists.return_value = False
        svc.tracker.has_active_task.return_value = False

        msg = make_message(subject="Fix the login bug")
        with patch(
            "airut.gateway.service.gateway.process_message",
            return_value=(CompletionReason.SUCCESS, "conv1"),
        ):
            svc._process_message_worker(
                msg, "new-slack", handler, handler.adapters["email"]
            )

        # Dashboard sender shows the readable name; authenticated_sender
        # keeps the canonical user ID.
        svc.tracker.update_task_display_title.assert_called_once_with(
            "new-slack",
            "Fix the login bug",
            sender="Alice Anderson <U07ABC123>",
            authenticated_sender="U07ABC123",
        )

    def test_auth_exception_completes_task(
        self, email_config, tmp_path: Path
    ) -> None:
        """Task completes even when authenticate_and_parse raises.

        Regression: d0bfb11 moved authentication into the worker thread
        but the try/finally that ensures complete_task is called only
        wrapped process_message, not authenticate_and_parse. If auth
        raised an exception, the task stayed stuck in 'executing'.
        """
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.adapters[
            "email"
        ].authenticate_and_parse.side_effect = RuntimeError(
            "IMAP connection lost"
        )

        msg = make_message()
        svc._process_message_worker(
            msg, "new-7f2fdf9f", handler, handler.adapters["email"]
        )

        svc.tracker.set_authenticating.assert_called_once_with("new-7f2fdf9f")
        svc.tracker.complete_task.assert_called_once_with(
            "new-7f2fdf9f", CompletionReason.INTERNAL_ERROR, ""
        )

    def test_resume_sets_conversation_id(
        self, email_config, tmp_path: Path
    ) -> None:
        """When resuming an existing conversation, conversation_id is set.

        The worker calls set_conversation_id so the dashboard shows the
        task under the correct conversation.
        """
        from airut.dashboard.tracker import CompletionReason
        from airut.gateway.channel import ParsedMessage

        svc, handler = make_service(email_config, tmp_path)
        parsed = ParsedMessage(
            sender="user@example.com",
            body="Follow-up",
            conversation_id="aabb1122",
            model_hint=None,
            display_title="Re: [ID:aabb1122] Follow-up",
        )
        handler.adapters["email"].authenticate_and_parse.return_value = parsed
        handler.conversation_manager.exists.return_value = True
        svc.tracker.has_active_task.return_value = False

        msg = make_message()
        with patch(
            "airut.gateway.service.gateway.process_message",
            return_value=(CompletionReason.SUCCESS, "aabb1122"),
        ):
            svc._process_message_worker(
                msg, "new-deadbeef", handler, handler.adapters["email"]
            )

        # Task should have had conversation_id set
        svc.tracker.set_conversation_id.assert_called_with(
            "new-deadbeef", "aabb1122"
        )
        svc.tracker.complete_task.assert_called_once_with(
            "new-deadbeef", CompletionReason.SUCCESS, ""
        )

    def test_auth_failure_updates_display_title(
        self, email_config, tmp_path: Path
    ) -> None:
        """When auth fails, display_title updates to '(not authorized)'.

        Regression: unauthorized messages left the task with title
        '(authenticating)' and no sender recorded. The dashboard
        provided no visibility into who sent the rejected message.
        """
        svc, handler = make_service(email_config, tmp_path)
        handler.adapters[
            "email"
        ].authenticate_and_parse.side_effect = AuthenticationError(
            sender="hacker@evil.com",
            reason="sender not authorized",
        )

        msg = make_message(sender="hacker@evil.com")
        svc._process_message_worker(
            msg, "new-unauth01", handler, handler.adapters["email"]
        )

        # Display title should have been updated from "(authenticating)"
        svc.tracker.update_task_display_title.assert_called_once_with(
            "new-unauth01",
            "(not authorized)",
            sender="hacker@evil.com",
        )

    def test_auth_exception_not_swallowed(
        self, email_config, tmp_path: Path
    ) -> None:
        """Non-auth exceptions don't update display_title but still complete."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.adapters[
            "email"
        ].authenticate_and_parse.side_effect = RuntimeError("IMAP disconnect")

        msg = make_message()
        svc._process_message_worker(
            msg, "new-crash01", handler, handler.adapters["email"]
        )

        # Non-auth exceptions should NOT update display_title
        svc.tracker.update_task_display_title.assert_not_called()
        # But task should still be completed as failed
        svc.tracker.complete_task.assert_called_once_with(
            "new-crash01", CompletionReason.INTERNAL_ERROR, ""
        )


class TestDrainPending:
    def test_empty_queue_is_noop(self, email_config, tmp_path: Path) -> None:
        """_drain_pending with no pending messages does nothing."""
        svc, _ = make_service(email_config, tmp_path)
        # No entries in _pending_messages — should return immediately
        svc._drain_pending("conv-empty")
        # No task completion or pool submission should happen
        svc.tracker.complete_task.assert_not_called()

    def test_submits_to_pool(self, email_config, tmp_path: Path) -> None:
        """_drain_pending with pending messages submits to executor pool."""
        svc, handler = make_service(email_config, tmp_path)
        svc._pool = MagicMock(spec=WorkerPool)

        parsed = MagicMock(conversation_id="conv1")
        pending = PendingMessage(
            parsed=parsed,
            task_id="conv1",
            repo_handler=handler,
            adapter=handler.adapters["email"],
        )
        svc._pending_messages["conv1"] = pending

        svc._drain_pending("conv1")

        svc._pool.submit.assert_called_once_with(
            svc._process_pending_message, pending
        )
        # Pending entry should be popped after draining
        assert "conv1" not in svc._pending_messages

    def test_no_executor_pool_marks_internal_error(
        self, email_config, tmp_path: Path
    ) -> None:
        """_drain_pending without executor pool completes task as error."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)

        parsed = MagicMock(conversation_id="conv1")
        pending = PendingMessage(
            parsed=parsed,
            task_id="pending-task-1",
            repo_handler=handler,
            adapter=handler.adapters["email"],
        )
        svc._pending_messages["conv1"] = pending

        svc._drain_pending("conv1")

        svc.tracker.complete_task.assert_called_once_with(
            "pending-task-1",
            CompletionReason.INTERNAL_ERROR,
            "executor pool not running",
        )

    def test_after_stop_marks_internal_error(
        self, email_config, tmp_path: Path
    ) -> None:
        """A task outliving the grace period cannot drain into the pool.

        stop() shuts the pool down before tearing down the sandbox, so
        tasks terminated by the teardown finish afterwards.  Their drain
        must complete the follow-up instead of raising.
        """
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        svc._pool.start(1)
        svc.stop()

        parsed = MagicMock(conversation_id="conv1")
        svc._pending_messages["conv1"] = PendingMessage(
            parsed=parsed,
            task_id="pending-task-1",
            repo_handler=handler,
            adapter=handler.adapters["email"],
        )

        svc._drain_pending("conv1")

        svc.tracker.complete_task.assert_called_once_with(
            "pending-task-1",
            CompletionReason.INTERNAL_ERROR,
            "executor pool not running",
        )


class TestProcessPendingMessage:
    def test_existing_conversation_uses_lock(
        self, email_config, tmp_path: Path
    ) -> None:
        """_process_pending_message acquires lock for existing conversation."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.conversation_manager.exists.return_value = True
        parsed = MagicMock(conversation_id="conv1")
        pending = PendingMessage(
            parsed=parsed,
            task_id="task-1",
            repo_handler=handler,
            adapter=handler.adapters["email"],
        )

        with patch(
            "airut.gateway.service.gateway.process_message",
            return_value=(CompletionReason.SUCCESS, "conv1"),
        ):
            svc._process_pending_message(pending)

        svc.tracker.set_executing.assert_called_once_with("task-1")
        svc.tracker.complete_task.assert_called_once_with(
            "task-1", CompletionReason.SUCCESS, ""
        )

    def test_new_conversation_no_lock(
        self, email_config, tmp_path: Path
    ) -> None:
        """_process_pending_message without existing conversation skips lock."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.conversation_manager.exists.return_value = False
        parsed = MagicMock(conversation_id=None)
        pending = PendingMessage(
            parsed=parsed,
            task_id="task-2",
            repo_handler=handler,
            adapter=handler.adapters["email"],
        )

        with patch(
            "airut.gateway.service.gateway.process_message",
            return_value=(CompletionReason.EXECUTION_FAILED, None),
        ):
            svc._process_pending_message(pending)

        svc.tracker.set_executing.assert_called_once_with("task-2")
        svc.tracker.complete_task.assert_called_once_with(
            "task-2", CompletionReason.EXECUTION_FAILED, ""
        )

    def test_exception_marks_internal_error(
        self, email_config, tmp_path: Path
    ) -> None:
        """_process_pending_message exception completes as INTERNAL_ERROR."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.conversation_manager.exists.return_value = False
        parsed = MagicMock(conversation_id=None)
        pending = PendingMessage(
            parsed=parsed,
            task_id="task-3",
            repo_handler=handler,
            adapter=handler.adapters["email"],
        )

        with patch(
            "airut.gateway.service.gateway.process_message",
            side_effect=RuntimeError("kaboom"),
        ):
            svc._process_pending_message(pending)

        svc.tracker.complete_task.assert_called_once_with(
            "task-3", CompletionReason.INTERNAL_ERROR, ""
        )

    def test_uses_returned_conv_id(self, email_config, tmp_path: Path) -> None:
        """_process_pending_message uses task_id for completion."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.conversation_manager.exists.return_value = False
        parsed = MagicMock(conversation_id=None)
        pending = PendingMessage(
            parsed=parsed,
            task_id="task-4",
            repo_handler=handler,
            adapter=handler.adapters["email"],
        )

        with patch(
            "airut.gateway.service.gateway.process_message",
            return_value=(CompletionReason.SUCCESS, "real-conv-id"),
        ):
            svc._process_pending_message(pending)

        svc.tracker.complete_task.assert_called_once_with(
            "task-4", CompletionReason.SUCCESS, ""
        )

    def test_drains_pending_after_completion(
        self, email_config, tmp_path: Path
    ) -> None:
        """_process_pending_message calls _drain_pending after finishing."""
        from airut.dashboard.tracker import CompletionReason

        svc, handler = make_service(email_config, tmp_path)
        handler.conversation_manager.exists.return_value = False
        parsed = MagicMock(conversation_id=None)
        pending = PendingMessage(
            parsed=parsed,
            task_id="task-5",
            repo_handler=handler,
            adapter=handler.adapters["email"],
        )

        with (
            patch(
                "airut.gateway.service.gateway.process_message",
                return_value=(CompletionReason.SUCCESS, "conv-5"),
            ),
            patch.object(svc, "_drain_pending") as mock_drain,
        ):
            svc._process_pending_message(pending)

        mock_drain.assert_called_once_with("conv-5")


class TestStartStop:
    def test_signal_while_stop_holds_reload_lock(
        self, email_config, tmp_path: Path
    ) -> None:
        """A signal landing inside stop()'s locked section cannot re-enter.

        stop() runs on the main thread, in the SIGINT/SIGTERM handler and
        in main()'s finally block.  A signal arriving while it holds the
        non-reentrant ``_reload_lock`` runs stop() again on that same
        thread; blocking on the lock there would deadlock.
        """
        svc, _ = make_service(email_config, tmp_path)
        lock = threading.Lock()
        signalled = False

        class SignalWhileHeld:
            def __enter__(self) -> None:
                nonlocal signalled
                # Acquiring a lock this thread already holds would hang.
                assert not lock.locked(), "stop() re-entered the lock"
                lock.acquire()
                if not signalled:
                    signalled = True
                    svc.stop()  # The signal handler runs here.

            def __exit__(self, *exc: object) -> None:
                lock.release()

        with patch.object(svc, "_reload_lock", SignalWhileHeld()):
            svc.stop()

        assert signalled
        assert svc._stopped
        svc.sandbox.shutdown.assert_called_once()

    def test_signal_while_main_thread_idles(
        self, email_config, tmp_path: Path
    ) -> None:
        """The shutdown signal can land as start() begins to idle.

        The handler runs stop() on the main thread, and stop() sets the
        shutdown event, which takes the event's internal lock.
        ``Event.wait()`` holds that lock for a moment as it begins, so
        the main thread must not idle in it.
        """
        svc, _ = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)
        main_thread = threading.current_thread()

        class SignalDuringWait(threading.Event):
            in_wait = False

            def wait(self, timeout: float | None = None) -> bool:
                if (
                    timeout is None
                    and threading.current_thread() is main_thread
                ):
                    # Event.wait() holds the event's lock here.
                    self.in_wait = True
                    try:
                        svc.stop()  # The signal handler runs here.
                    finally:
                        self.in_wait = False
                return super().wait(timeout)

            def set(self) -> None:
                assert not self.in_wait, "set() would block on wait()'s lock"
                super().set()

        svc._shutdown_event = SignalDuringWait()
        latch = svc._shutdown_latch

        def signal_during_acquire(
            blocking: bool = True, timeout: float = -1
        ) -> bool:
            svc.stop()  # The signal handler runs inside acquire().
            # Non-blocking: a regression must fail, not hang.
            acquired = latch.acquire(blocking=False)
            assert acquired, "stop() did not release the latch"
            return acquired

        svc._shutdown_latch = MagicMock(
            acquire=signal_during_acquire, release=latch.release
        )

        svc.start()

        assert svc._shutdown_event.is_set()
        svc.sandbox.shutdown.assert_called_once()

    def test_stop_already_stopped_past_entry_check(
        self, email_config, tmp_path: Path
    ) -> None:
        """stop() returns if the service was stopped after its entry check.

        Simulates a call that has passed the entry check when another
        call has already stopped the service: two threads can both pass
        the check, and a signal can land between a call's check and its
        flag.  The call that takes the reload lock second sees
        ``_stopped`` and does nothing.
        """
        svc, _ = make_service(email_config, tmp_path)
        svc._stopped = True

        svc.stop()

        svc.sandbox.shutdown.assert_not_called()

    def test_start_calls_components(self, email_config, tmp_path: Path) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)

        # Make listener.start stop the service immediately
        def fake_start(**kwargs):
            svc._signal_shutdown()

        handler.adapters["email"].listener.start.side_effect = fake_start

        svc.start()

        handler.conversation_manager.mirror.update_mirror.assert_called_once()
        handler.adapters["email"].listener.start.assert_called_once()
        assert svc._pool.running

    def test_start_with_dashboard(self, email_config, tmp_path: Path) -> None:
        svc, handler = make_service(
            email_config, tmp_path, dashboard_enabled=True
        )

        def fake_start(**kwargs):
            svc._signal_shutdown()

        handler.adapters["email"].listener.start.side_effect = fake_start

        with (
            patch("airut.gateway.service.gateway.DashboardServer") as mock_ds,
        ):
            update_global(svc, dashboard_enabled=True)
            svc.start()
        mock_ds.return_value.start.assert_called_once()

    def test_stop_idempotent(self, email_config, tmp_path: Path) -> None:
        svc, handler = make_service(email_config, tmp_path)
        svc.stop()
        svc.stop()  # Second call should be no-op
        handler.adapters["email"].listener.stop.assert_called_once()

    def test_stop_without_start(self, email_config, tmp_path: Path) -> None:
        """stop() before start() completes without error."""
        svc, handler = make_service(email_config, tmp_path)
        svc.stop()
        assert svc._running is False
        assert svc._stopped is True
        handler.adapters["email"].listener.stop.assert_called_once()

    def test_stop_tears_down_sandbox_after_pending(
        self, email_config, tmp_path: Path
    ) -> None:
        """Running tasks keep their sandbox during the grace period.

        Regression test: stop() tore down the sandbox (every network
        proxy and network, which removes the task containers on them)
        before waiting for pending executions, so running tasks were
        terminated at the start of shutdown.
        """
        svc, handler = make_service(email_config, tmp_path)
        svc._pool = MagicMock(spec=WorkerPool)
        update_global(svc, shutdown_timeout_seconds=5)

        events: list[str] = []
        listener = handler.adapters["email"].listener
        listener.stop.side_effect = lambda: events.append("listener_stop")
        svc._pool.drain.side_effect = lambda timeout: events.append("drain")
        svc._pool.shutdown.side_effect = lambda **kw: events.append(
            "pool_shutdown"
        )
        svc.sandbox.shutdown.side_effect = lambda: events.append(
            "sandbox_shutdown"
        )

        svc.stop()

        assert events == [
            "listener_stop",
            "drain",
            "pool_shutdown",
            "sandbox_shutdown",
        ]
        svc._pool.drain.assert_called_once_with(5)
        # cancel_futures: a follow-up queued after the drain's last
        # snapshot must not run.
        svc._pool.shutdown.assert_called_once_with(cancel_futures=True)

    def test_stop_with_scheduler(self, email_config, tmp_path: Path) -> None:
        svc, _ = make_service(email_config, tmp_path)
        svc._scheduler = MagicMock()
        svc.stop()
        svc._scheduler.stop.assert_called_once()

    def test_stop_with_dashboard(self, email_config, tmp_path: Path) -> None:
        svc, _ = make_service(email_config, tmp_path)
        svc.dashboard = MagicMock()
        svc.stop()
        svc.dashboard.stop.assert_called_once()

    def test_stop_no_pool(self, email_config, tmp_path: Path) -> None:
        svc, _ = make_service(email_config, tmp_path)
        svc.stop()  # should not raise

    def test_start_keyboard_interrupt(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)

        interrupt_idle(svc)

        svc.start()  # Should handle KeyboardInterrupt gracefully

    def test_start_main_loop_wakes_on_shutdown_event(
        self, email_config, tmp_path: Path
    ) -> None:
        """stop() from another thread wakes the idle main thread at once.

        Verifies that releasing the shutdown latch wakes the main thread
        rather than it noticing only at its next periodic wake.
        """
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)

        # Schedule stop() from a timer to unblock the main loop
        timer = threading.Timer(0.05, svc.stop)
        timer.start()

        start_time = time.monotonic()
        svc.start()
        elapsed = time.monotonic() - start_time

        # A periodic wake would take at least _IDLE_WAKE_SECONDS.
        assert elapsed < _IDLE_WAKE_SECONDS

    def test_signal_delivered_to_other_thread_wakes_idle_main_thread(
        self, email_config, tmp_path: Path
    ) -> None:
        """A shutdown signal received by a non-main thread still stops.

        The kernel may deliver a process-directed SIGTERM to any thread
        that does not block it, and does so in practice while other
        threads are spawning subprocesses.  CPython then only flags the
        signal; the Python handler runs once the main thread next
        executes bytecode.  A main thread blocked in an untimed
        ``acquire()`` is never woken, so shutdown would hang.
        """
        svc, _ = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)
        main_ident = threading.get_ident()
        handled = threading.Event()
        idle = threading.Event()
        handled_unaided = False

        def handler(signum: int, frame: types.FrameType | None) -> None:
            handled.set()
            svc.stop()

        class IdleLatch:
            """Delegates to the real latch, flagging the main thread idle."""

            def __init__(self, lock: threading.Lock) -> None:
                self._lock = lock

            def acquire(
                self, blocking: bool = True, timeout: float = -1
            ) -> bool:
                idle.set()
                return self._lock.acquire(blocking, timeout)

            def release(self) -> None:
                self._lock.release()

        def deliver_to_this_thread() -> None:
            nonlocal handled_unaided
            if not idle.wait(timeout=5):
                # start() is not idling on the latch; stop it so the
                # test fails rather than hangs.
                svc.stop()
                return
            # Let the main thread block inside acquire().  Signalled any
            # earlier, it would run the handler before blocking and the
            # test would pass even with an untimed acquire().
            time.sleep(0.2)
            signal.pthread_kill(threading.get_ident(), signal.SIGTERM)
            handled_unaided = handled.wait(timeout=5)
            if not handled_unaided:
                # Wake the main thread so a regression fails, not hangs.
                signal.pthread_kill(main_ident, signal.SIGTERM)

        svc._shutdown_latch = IdleLatch(svc._shutdown_latch)
        previous = signal.signal(signal.SIGTERM, handler)
        sender = threading.Thread(target=deliver_to_this_thread, daemon=True)
        try:
            sender.start()
            svc.start()
        finally:
            # The sender's waits are bounded.  Join before restoring the
            # handler so it never signals itself with the default
            # SIGTERM action, which would kill the test process.
            sender.join()
            signal.signal(signal.SIGTERM, previous)

        assert handled_unaided, "SIGTERM on another thread did not stop"
        svc.sandbox.shutdown.assert_called_once()

    def test_stop_during_boot_does_not_orphan_listeners(
        self, email_config, tmp_path: Path
    ) -> None:
        """stop() during boot aborts without orphaning listener threads.

        Regression test: if stop() ran before _boot() started listeners,
        channel_listener.start() would reset _running=True and clear the
        stop event, creating an orphaned polling thread that was never
        stopped.  _boot() now checks _shutdown_event before starting
        listeners, and start() re-stops any that slipped through the
        race window.
        """
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)

        # Call stop() during sandbox.startup() — before listeners start.
        # This simulates the race: stop() runs, then boot continues.
        def stop_during_startup():
            svc.stop()

        svc.sandbox.startup.side_effect = stop_during_startup

        start_time = time.monotonic()
        svc.start()
        elapsed = time.monotonic() - start_time

        # Should complete quickly (no orphan thread blocking teardown)
        assert elapsed < 1.0

        # Listener.start should NOT have been called — boot aborted
        handler.adapters["email"].listener.start.assert_not_called()

    def test_stop_before_dashboard_created_stops_dashboard(
        self, email_config, tmp_path: Path
    ) -> None:
        """start() stops a dashboard that stop() ran too early to see.

        stop() runs on another thread than start() and can finish before
        start() creates the dashboard, so it has none to stop.
        """
        svc, _ = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=True)

        with patch("airut.gateway.service.gateway.DashboardServer") as mock_ds:
            svc.stop()
            svc.start()

        mock_ds.return_value.stop.assert_called_once()

    def test_stop_before_pool_created_shuts_pool_down(
        self, email_config, tmp_path: Path
    ) -> None:
        """start() shuts down a pool that stop() ran too early to see.

        stop() runs on another thread than start(); when it lands after
        boot's shutdown check but before the pool exists, it has no pool
        to shut down.
        """
        svc, _ = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)
        real_start = svc._pool.start

        def stop_then_start(max_workers: int) -> None:
            svc.stop()
            real_start(max_workers)

        with (
            patch.object(svc._pool, "start", side_effect=stop_then_start),
            patch.object(
                svc._pool, "shutdown", wraps=svc._pool.shutdown
            ) as shutdown,
            patch("airut.gateway.service.gateway.Scheduler"),
        ):
            svc.start()

        assert not svc._pool.running
        # stop() cancels queued work after its drain; the re-stop path
        # shuts the late pool down without cancelling.
        assert shutdown.call_args_list == [
            call(cancel_futures=True),
            call(cancel_futures=False),
        ]

    def test_stop_during_boot_stops_scheduler_and_watcher(
        self, email_config, tmp_path: Path
    ) -> None:
        """start() stops a scheduler and watcher stop() ran too early to see.

        stop() runs on another thread than start(); when it runs before
        boot creates the scheduler and config watcher, it has none to
        stop.
        """
        from airut.config.source import YamlConfigSource

        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)
        svc._config_source = MagicMock(spec=YamlConfigSource)
        svc._config_source.path = tmp_path / "airut.yaml"
        handler.start_listener = svc.stop

        with (
            patch("airut.gateway.service.gateway.Scheduler") as mock_sched,
            patch(
                "airut.gateway.service.gateway.ConfigFileWatcher"
            ) as mock_cfw,
        ):
            svc.start()

        mock_sched.return_value.stop.assert_called_once()
        mock_cfw.return_value.stop.assert_called_once()

    def test_stop_during_boot_cleanup_waits_for_stop(
        self, email_config, tmp_path: Path
    ) -> None:
        """start() re-stops components only after stop() has finished.

        Components' stop() methods are not safe to run concurrently
        with themselves, so start() must not re-stop a component while
        stop() on another thread is still stopping it.
        """
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)
        stopper = threading.Thread(target=svc.stop)
        stopping = threading.Event()
        overlap = threading.Event()
        lock = threading.Lock()
        active = 0
        calls = 0

        def stop_listener() -> None:
            nonlocal active, calls
            with lock:
                active += 1
                calls += 1
                if active > 1:
                    overlap.set()
            stopping.set()
            # The first call lingers so that a concurrent second call
            # would overlap it; a sequential one comes after it.
            overlap.wait(timeout=0.2)
            with lock:
                active -= 1

        def start_listener_then_stop() -> None:
            stopper.start()
            stopping.wait()

        handler.start_listener = start_listener_then_stop
        handler.stop = stop_listener

        with patch("airut.gateway.service.gateway.Scheduler"):
            svc.start()
        stopper.join()

        assert not overlap.is_set()
        assert calls == 2  # by stop(), then by start() cleaning up

    def test_stop_during_boot_mid_listener_loop(
        self, email_config, tmp_path: Path
    ) -> None:
        """stop() during the listener loop skips remaining repos."""
        from airut.gateway.service.repo_handler import RepoHandler

        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)

        # First handler triggers stop
        def start_and_stop():
            svc.stop()

        handler.start_listener = start_and_stop

        # Second handler should NOT be started
        mock_handler2 = MagicMock(spec=RepoHandler)
        mock_handler2.config = MagicMock()
        mock_handler2.config.repo_id = "repo2"
        mock_handler2.config.git_repo_url = "https://example.com/repo2"
        mock_handler2.config.channels = {
            "email": MagicMock(
                channel_info="imap2.example.com", channel_detail=""
            )
        }
        mock_handler2.config.storage_dir = tmp_path / "s2"
        svc.repo_handlers["repo2"] = mock_handler2

        svc.start()

        # repo2 should not have been started
        mock_handler2.start_listener.assert_not_called()


class TestRepoHandlerInitError:
    def test_repo_handler_init_error_recorded(
        self, email_config, tmp_path: Path
    ) -> None:
        """RepoHandler.__init__ failure is recorded in _init_errors."""
        from airut.gateway.config import GlobalConfig, ServerConfig

        global_config = GlobalConfig(dashboard_enabled=False)
        server_config = ServerConfig(
            global_config=global_config, repos={"test": email_config}
        )

        # Make RepoHandler init fail by patching ConversationManager
        with (
            patch("airut.gateway.service.repo_handler.create_adapters"),
            patch(
                "airut.gateway.service.repo_handler.ConversationManager",
                side_effect=RuntimeError("Git clone failed"),
            ),
            patch("airut.gateway.service.gateway.capture_version_info") as mv,
            patch("airut.gateway.service.gateway.TaskTracker"),
            patch("airut.gateway.service.gateway.Sandbox"),
            patch(
                "airut.gateway.service.gateway.get_system_resolver",
                return_value="127.0.0.53",
            ),
        ):
            mv.return_value = (MagicMock(git_sha="x"), MagicMock())
            svc = GatewayService(server_config, repo_root=tmp_path)

        # Handler was not created, but error was recorded
        assert "test" not in svc.repo_handlers
        assert "test" in svc._init_errors
        assert svc._init_errors["test"][0] == "RuntimeError"
        assert "Git clone failed" in svc._init_errors["test"][1]

    def test_init_error_recorded_as_failed_repo_state(
        self, email_config, tmp_path: Path
    ) -> None:
        """Init errors become FAILED repo_states when start() is called."""
        import pytest

        from airut.dashboard.tracker import RepoStatus
        from airut.gateway.config import GlobalConfig, ServerConfig

        global_config = GlobalConfig(dashboard_enabled=False)
        server_config = ServerConfig(
            global_config=global_config, repos={"test": email_config}
        )

        with (
            patch("airut.gateway.service.repo_handler.create_adapters"),
            patch(
                "airut.gateway.service.repo_handler.ConversationManager",
                side_effect=RuntimeError("Git clone failed"),
            ),
            patch("airut.gateway.service.gateway.capture_version_info") as mv,
            patch("airut.gateway.service.gateway.TaskTracker"),
            patch("airut.gateway.service.gateway.Sandbox"),
            patch(
                "airut.gateway.service.gateway.get_system_resolver",
                return_value="127.0.0.53",
            ),
        ):
            mv.return_value = (MagicMock(git_sha="x"), MagicMock())
            svc = GatewayService(server_config, repo_root=tmp_path)

        # start() should fail since all repos failed during init
        with pytest.raises(RuntimeError, match="All 1 repo"):
            svc.start()

        # Error should be in repo_states
        repo_states = {r.repo_id: r for r in svc._repos_store.get().value}
        assert len(repo_states) == 1
        assert repo_states["test"].status == RepoStatus.FAILED
        assert "Git clone failed" in (repo_states["test"].error_message or "")


class TestStartRepoInitFailure:
    def test_repo_init_fails_records_error(
        self, email_config, tmp_path: Path
    ) -> None:
        """When a repo fails to init, error is recorded in repo_states."""
        import pytest

        from airut.dashboard.tracker import RepoStatus

        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)

        # Make the repo fail during start_listener via mock's side_effect
        handler.conversation_manager.mirror.update_mirror.side_effect = (
            RuntimeError("IMAP auth failed")
        )

        # All repos fail so should raise
        with pytest.raises(RuntimeError, match="All 1 repo"):
            svc.start()

        # Check that error was recorded
        repo_states = {r.repo_id: r for r in svc._repos_store.get().value}
        assert len(repo_states) == 1
        assert repo_states["test"].status == RepoStatus.FAILED
        err_msg = repo_states["test"].error_message or ""
        assert "IMAP auth failed" in err_msg
        assert repo_states["test"].error_type == "RuntimeError"

    def test_all_repos_fail_raises(self, email_config, tmp_path: Path) -> None:
        """When all repos fail, service should raise RuntimeError."""
        import pytest

        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)

        # Make the repo fail during start_listener
        handler.adapters["email"].listener.start.side_effect = RuntimeError(
            "Connection refused"
        )

        with pytest.raises(RuntimeError, match="All 1 repo"):
            svc.start()

    def test_partial_failure_logs_warning(
        self, email_config, tmp_path: Path
    ) -> None:
        """When some repos fail but at least one starts, service continues."""
        from airut.gateway.service.repo_handler import RepoHandler

        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)

        # Exit the idle wait without setting the shutdown event, so
        # _boot() completes without seeing shutdown_event.is_set().
        interrupt_idle(svc)

        # Add a second mock handler that will fail
        mock_handler2 = MagicMock(spec=RepoHandler)
        mock_handler2.config = MagicMock()
        mock_handler2.config.repo_id = "repo2"
        mock_handler2.config.git_repo_url = "https://example.com/repo2"
        mock_handler2.config.channels = {
            "email": MagicMock(
                channel_info="imap2.example.com", channel_detail=""
            )
        }
        mock_handler2.config.storage_dir = tmp_path / "s2"
        mock_handler2.start_listener.side_effect = RuntimeError("Auth failed")
        svc.repo_handlers["repo2"] = mock_handler2

        svc.start()

        # Service should start with partial failure
        repo_states = {r.repo_id: r for r in svc._repos_store.get().value}
        assert len(repo_states) == 2
        from airut.dashboard.tracker import RepoStatus

        assert repo_states["test"].status == RepoStatus.LIVE
        assert repo_states["repo2"].status == RepoStatus.FAILED


class TestBootState:
    def test_boot_state_ready_on_success(
        self, email_config, tmp_path: Path
    ) -> None:
        """Boot state should be READY after successful start."""
        from airut.dashboard.tracker import BootPhase

        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)

        def fake_start(**kwargs):
            svc._signal_shutdown()

        handler.adapters["email"].listener.start.side_effect = fake_start

        svc.start()

        boot = svc._boot_store.get().value
        assert boot.phase == BootPhase.READY
        assert boot.completed_at is not None

    def test_boot_state_failed_on_error(
        self, email_config, tmp_path: Path
    ) -> None:
        """Boot state should be FAILED when boot raises."""
        import pytest

        from airut.dashboard.tracker import BootPhase

        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)

        handler.adapters["email"].listener.start.side_effect = RuntimeError(
            "Connection refused"
        )

        with pytest.raises(RuntimeError, match="All 1 repo"):
            svc.start()

        boot = svc._boot_store.get().value
        assert boot.phase == BootPhase.FAILED
        assert boot.error_message is not None
        assert "All 1 repo" in boot.error_message
        assert boot.error_type == "RuntimeError"
        assert boot.error_traceback is not None

    def test_resilient_mode_stays_alive(
        self, email_config, tmp_path: Path
    ) -> None:
        """Resilient mode should not raise on boot failure."""
        from airut.dashboard.tracker import BootPhase

        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, dashboard_enabled=False)

        handler.adapters["email"].listener.start.side_effect = RuntimeError(
            "Connection refused"
        )

        interrupt_idle(svc)

        svc.start(resilient=True)

        boot = svc._boot_store.get().value
        assert boot.phase == BootPhase.FAILED
        assert boot.error_message is not None

    def test_dashboard_stopped_on_boot_failure(
        self, email_config, tmp_path: Path
    ) -> None:
        """Dashboard stopped cleanly on boot failure (non-resilient)."""
        import pytest

        svc, handler = make_service(
            email_config, tmp_path, dashboard_enabled=True
        )

        handler.adapters["email"].listener.start.side_effect = RuntimeError(
            "fail"
        )

        with (
            patch("airut.gateway.service.gateway.DashboardServer") as mock_ds,
            pytest.raises(RuntimeError, match="All 1 repo"),
        ):
            svc.start()

        mock_ds.return_value.stop.assert_called_once()

    def test_dashboard_started_early(
        self, email_config, tmp_path: Path
    ) -> None:
        """Dashboard should start before boot completes."""
        svc, handler = make_service(
            email_config, tmp_path, dashboard_enabled=True
        )

        dashboard_started_during_boot = False

        original_boot = svc._boot

        def check_dashboard_then_boot():
            nonlocal dashboard_started_during_boot
            # Dashboard should already be started when _boot runs
            dashboard_started_during_boot = svc.dashboard is not None
            svc._signal_shutdown()
            return original_boot()

        with (
            patch("airut.gateway.service.gateway.DashboardServer") as mock_ds,
        ):
            svc._boot = check_dashboard_then_boot
            svc.start()

        assert dashboard_started_during_boot
        mock_ds.return_value.start.assert_called_once()


class TestStateProviders:
    def test_get_repo_states(self, email_config, tmp_path: Path) -> None:
        """_get_repo_states returns dirs based on repos_store."""
        from airut.dashboard.tracker import ChannelInfo, RepoState, RepoStatus

        svc, _ = make_service(email_config, tmp_path)
        svc._repos_store.update(
            (
                RepoState(
                    repo_id="r1",
                    status=RepoStatus.LIVE,
                    git_repo_url="https://example.com/r1",
                    channels=(
                        ChannelInfo(
                            channel_type="email", info="imap.example.com"
                        ),
                    ),
                    storage_dir="/s/r1",
                ),
            )
        )
        result = svc._repos_store.get().value
        assert len(result) == 1
        assert result[0].repo_id == "r1"

    def test_get_work_dirs(self, email_config, tmp_path: Path) -> None:
        """_get_work_dirs returns dirs for non-failed repos."""
        from airut.dashboard.tracker import ChannelInfo, RepoState, RepoStatus

        svc, handler = make_service(email_config, tmp_path)
        svc._repos_store.update(
            (
                RepoState(
                    repo_id="test",
                    status=RepoStatus.LIVE,
                    git_repo_url="https://example.com/r1",
                    channels=(
                        ChannelInfo(
                            channel_type="email", info="imap.example.com"
                        ),
                    ),
                    storage_dir="/s/test",
                ),
            )
        )
        result = svc._get_work_dirs()
        assert len(result) == 1
        assert result[0] == handler.conversation_manager.conversations_dir

    def test_get_work_dirs_includes_failed(
        self, email_config, tmp_path: Path
    ) -> None:
        """_get_work_dirs includes FAILED repos that have a handler.

        A repo whose listener has failed still has its conversations,
        including ones whose tasks are still running.
        """
        from airut.dashboard.tracker import ChannelInfo, RepoState, RepoStatus

        svc, handler = make_service(email_config, tmp_path)
        svc._repos_store.update(
            (
                RepoState(
                    repo_id="test",
                    status=RepoStatus.FAILED,
                    git_repo_url="https://example.com/r1",
                    channels=(
                        ChannelInfo(
                            channel_type="email", info="imap.example.com"
                        ),
                    ),
                    storage_dir="/s/test",
                ),
            )
        )
        result = svc._get_work_dirs()
        assert result == [handler.conversation_manager.conversations_dir]

    def test_get_work_dirs_includes_reload_pending(
        self, email_config, tmp_path: Path
    ) -> None:
        """_get_work_dirs includes repos with RELOAD_PENDING status."""
        from airut.dashboard.tracker import ChannelInfo, RepoState, RepoStatus

        svc, handler = make_service(email_config, tmp_path)
        svc._repos_store.update(
            (
                RepoState(
                    repo_id="test",
                    status=RepoStatus.RELOAD_PENDING,
                    git_repo_url="https://example.com/r1",
                    channels=(
                        ChannelInfo(
                            channel_type="email", info="imap.example.com"
                        ),
                    ),
                    storage_dir="/s/test",
                ),
            )
        )
        result = svc._get_work_dirs()
        assert len(result) == 1
        assert result[0] == handler.conversation_manager.conversations_dir

    def test_get_work_dirs_includes_reloading(
        self, email_config, tmp_path: Path
    ) -> None:
        """_get_work_dirs includes repos with RELOADING status."""
        from airut.dashboard.tracker import ChannelInfo, RepoState, RepoStatus

        svc, handler = make_service(email_config, tmp_path)
        svc._repos_store.update(
            (
                RepoState(
                    repo_id="test",
                    status=RepoStatus.RELOADING,
                    git_repo_url="https://example.com/r1",
                    channels=(
                        ChannelInfo(
                            channel_type="email", info="imap.example.com"
                        ),
                    ),
                    storage_dir="/s/test",
                ),
            )
        )
        result = svc._get_work_dirs()
        assert len(result) == 1
        assert result[0] == handler.conversation_manager.conversations_dir


class TestStopExecution:
    def test_found_active_task(self, email_config, tmp_path: Path) -> None:
        svc, handler = make_service(email_config, tmp_path)
        mock_task = MagicMock()
        mock_task.stop.return_value = True
        svc._active_tasks["conv1"] = mock_task
        assert svc._stop_execution("conv1") is True
        mock_task.stop.assert_called_once()

    def test_not_found(self, email_config, tmp_path: Path) -> None:
        svc, handler = make_service(email_config, tmp_path)
        assert svc._stop_execution("conv1") is False


class TestGarbageCollectorThread:
    def test_removes_old_conversations(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        conv_path = tmp_path / "old_conv"
        conv_path.mkdir()
        # Make it old (> 7 days)
        old_time = time.time() - (8 * 24 * 60 * 60)
        os.utime(conv_path, (old_time, old_time))

        handler.conversation_manager.list_all.return_value = ["conv1"]
        handler.conversation_manager.get_workspace_path.return_value = conv_path

        # First wait: False (timeout, run GC); second: True (shutdown)
        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        svc._garbage_collector_thread()

        handler.conversation_manager.delete.assert_called_once_with("conv1")

    def test_keeps_recent_conversations(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        conv_path = tmp_path / "new_conv"
        conv_path.mkdir()

        handler.conversation_manager.list_all.return_value = ["conv1"]
        handler.conversation_manager.get_workspace_path.return_value = conv_path

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        svc._garbage_collector_thread()

        handler.conversation_manager.delete.assert_not_called()

    def test_handles_exception(self, email_config, tmp_path: Path) -> None:
        svc, handler = make_service(email_config, tmp_path)
        handler.conversation_manager.list_all.side_effect = RuntimeError("boom")

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        svc._garbage_collector_thread()

    def test_nonexistent_path(self, email_config, tmp_path: Path) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        handler.conversation_manager.list_all.return_value = ["conv1"]
        handler.conversation_manager.get_workspace_path.return_value = (
            tmp_path / "nonexistent"
        )

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        svc._garbage_collector_thread()

        handler.conversation_manager.delete.assert_not_called()

    def test_calls_cleanup_conversations_after_deletion(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        conv_path = tmp_path / "old_conv"
        conv_path.mkdir()
        old_time = time.time() - (8 * 24 * 60 * 60)
        os.utime(conv_path, (old_time, old_time))

        # First list_all: pre-deletion scan; second: surviving set
        handler.conversation_manager.list_all.side_effect = [
            ["conv1", "conv2"],
            ["conv2"],
        ]
        handler.conversation_manager.get_workspace_path.return_value = conv_path

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        svc._garbage_collector_thread()

        adapter = handler.adapters["email"]
        adapter.cleanup_conversations.assert_called_once_with({"conv2"})

    def test_calls_cleanup_conversations_when_nothing_deleted(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        conv_path = tmp_path / "recent_conv"
        conv_path.mkdir()

        handler.conversation_manager.list_all.side_effect = [
            ["conv1"],
            ["conv1"],
        ]
        handler.conversation_manager.get_workspace_path.return_value = conv_path

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        svc._garbage_collector_thread()

        adapter = handler.adapters["email"]
        adapter.cleanup_conversations.assert_called_once_with({"conv1"})

    def test_cleanup_error_does_not_abort_gc(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        conv_path = tmp_path / "recent_conv"
        conv_path.mkdir()

        handler.conversation_manager.list_all.side_effect = [
            ["conv1"],
            ["conv1"],
        ]
        handler.conversation_manager.get_workspace_path.return_value = conv_path

        adapter = handler.adapters["email"]
        adapter.cleanup_conversations.side_effect = OSError("disk full")

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        # Should not raise despite cleanup failure
        svc._garbage_collector_thread()

    def test_calls_image_prune_when_enabled(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, image_prune=True, conversation_max_age_days=7)

        handler.conversation_manager.list_all.return_value = []
        svc.sandbox.prune_images.return_value = 2

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        svc._garbage_collector_thread()

        svc.sandbox.prune_images.assert_called_once()

    def test_skips_image_prune_when_disabled(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, image_prune=False, conversation_max_age_days=7)

        handler.conversation_manager.list_all.return_value = []

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        svc._garbage_collector_thread()

        svc.sandbox.prune_images.assert_not_called()

    def test_image_prune_error_does_not_abort_gc(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, image_prune=True, conversation_max_age_days=7)

        handler.conversation_manager.list_all.return_value = []
        svc.sandbox.prune_images.side_effect = OSError("prune failed")

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        # Should not crash
        svc._garbage_collector_thread()

    def test_image_prune_zero_removed(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, image_prune=True, conversation_max_age_days=7)

        handler.conversation_manager.list_all.return_value = []
        svc.sandbox.prune_images.return_value = 0

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        svc._garbage_collector_thread()

        svc.sandbox.prune_images.assert_called_once()

    def test_initial_delay_before_first_pass(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        handler.conversation_manager.list_all.return_value = []

        waits: list[float] = []

        def record_wait(timeout: float | None = None) -> bool:
            assert timeout is not None
            waits.append(timeout)
            # First call (initial delay): continue
            # Second call (interval): shutdown
            return len(waits) > 1

        svc._shutdown_event.wait = MagicMock(side_effect=record_wait)
        svc._garbage_collector_thread()

        assert len(waits) == 2
        assert waits[0] == svc.GC_INITIAL_DELAY
        assert waits[1] == svc.GC_INTERVAL

    def test_exits_during_initial_delay(
        self, email_config, tmp_path: Path
    ) -> None:
        svc, handler = make_service(email_config, tmp_path)

        # Shutdown during initial delay
        svc._shutdown_event.wait = MagicMock(return_value=True)
        svc._garbage_collector_thread()

        # Should exit without running any GC
        handler.conversation_manager.list_all.assert_not_called()

    def test_rereads_config_each_iteration(
        self, email_config, tmp_path: Path
    ) -> None:
        """GC re-reads config each iteration so reloads take effect.

        Verifies that conversation_max_age_days and image_prune are
        re-read from self.global_config each GC iteration rather than
        cached at thread start.
        """
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=30, image_prune=False)

        conv_path = tmp_path / "old_conv"
        conv_path.mkdir()
        # 10 days old: within 30d limit, outside 7d limit
        old_time = time.time() - (10 * 24 * 60 * 60)
        os.utime(conv_path, (old_time, old_time))

        handler.conversation_manager.list_all.return_value = ["conv1"]
        handler.conversation_manager.get_workspace_path.return_value = conv_path

        iteration = 0

        def wait_side_effect(timeout: float | None = None) -> bool:
            nonlocal iteration
            iteration += 1
            if iteration == 1:
                # Initial delay — continue
                return False
            if iteration == 2:
                # First pass done with 30d config (conv kept).
                # Simulate config reload: tighten max_age and enable
                # image_prune before next iteration.
                update_global(
                    svc, conversation_max_age_days=7, image_prune=True
                )
                return False
            # Third call — shutdown
            return True

        svc._shutdown_event.wait = MagicMock(side_effect=wait_side_effect)
        svc.sandbox.prune_images.return_value = 0
        svc._garbage_collector_thread()

        # Second iteration should use the new config:
        # conv1 is 10 days old > 7 days → deleted
        handler.conversation_manager.delete.assert_called_with("conv1")
        # image_prune was flipped to True → prune called
        svc.sandbox.prune_images.assert_called_once()

    def test_safe_with_concurrent_repo_handlers_modification(
        self, email_config, tmp_path: Path
    ) -> None:
        """GC snapshots repo_handlers for safe concurrent iteration.

        Verifies that list() snapshot prevents RuntimeError when config
        reload modifies repo_handlers concurrently.
        """
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        handler.conversation_manager.list_all.return_value = []

        # Simulate a config reload adding a repo while GC iterates.
        # With list() snapshot, the loop body won't see the new entry
        # and won't raise RuntimeError.
        original_list_all = handler.conversation_manager.list_all

        def mutate_during_gc(*args: object, **kwargs: object) -> list[str]:
            # Add a new repo handler mid-iteration
            mock_handler = MagicMock()
            mock_handler.conversation_manager.list_all.return_value = []
            mock_handler.adapters = {}
            svc.repo_handlers["new_repo"] = mock_handler
            return original_list_all(*args, **kwargs)

        handler.conversation_manager.list_all.side_effect = mutate_during_gc

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        # Should not raise RuntimeError
        svc._garbage_collector_thread()

        # Clean up
        del svc.repo_handlers["new_repo"]

    def test_gc_claude_binaries_prunes_inactive(
        self, email_config, tmp_path: Path
    ) -> None:
        """GC prunes cached Claude binaries not referenced by config."""
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        handler.conversation_manager.list_all.return_value = []

        # Configure the cache mock
        svc.claude_binary_cache.resolve_version.return_value = "1.0.0"
        svc.claude_binary_cache.prune.return_value = 2

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        svc._garbage_collector_thread()

        svc.claude_binary_cache.prune.assert_called_once()
        call_args = svc.claude_binary_cache.prune.call_args[0][0]
        assert "1.0.0" in call_args

    def test_gc_claude_binaries_zero_removed(
        self, email_config, tmp_path: Path
    ) -> None:
        """GC logs debug when no binaries removed."""
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        handler.conversation_manager.list_all.return_value = []

        svc.claude_binary_cache.resolve_version.return_value = "1.0.0"
        svc.claude_binary_cache.prune.return_value = 0

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        svc._garbage_collector_thread()

    def test_gc_claude_binaries_resolve_error(
        self, email_config, tmp_path: Path
    ) -> None:
        """GC skips pruning when version resolution fails.

        An incomplete active set would delete in-use binaries and force
        a several-hundred-megabyte re-download on the next task.
        """
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        handler.conversation_manager.list_all.return_value = []

        svc.claude_binary_cache.resolve_version.side_effect = RuntimeError(
            "resolve failed"
        )
        svc.claude_binary_cache.prune.return_value = 0

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        # Should not crash
        svc._garbage_collector_thread()

        svc.claude_binary_cache.prune.assert_not_called()

    def test_gc_claude_binaries_repo_version_resolve_error(
        self, email_config, tmp_path: Path
    ) -> None:
        """GC handles per-repo version resolution failure."""
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)
        update_repo(handler, claude_version="2.0.0")

        handler.conversation_manager.list_all.return_value = []

        def resolve_side_effect(version):
            if version == "2.0.0":
                raise RuntimeError("repo resolve failed")
            return "1.0.0"

        svc.claude_binary_cache.resolve_version.side_effect = (
            resolve_side_effect
        )
        svc.claude_binary_cache.prune.return_value = 0

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        # Should not crash despite repo-level failure
        svc._garbage_collector_thread()

        # One unresolvable repo is enough to skip the whole sweep.
        svc.claude_binary_cache.prune.assert_not_called()

    def test_gc_claude_binaries_none_cache(
        self, email_config, tmp_path: Path
    ) -> None:
        """GC skips binary pruning when cache is None."""
        svc, handler = make_service(email_config, tmp_path)
        update_global(svc, conversation_max_age_days=7)

        handler.conversation_manager.list_all.return_value = []
        svc.claude_binary_cache = None

        svc._shutdown_event.wait = MagicMock(side_effect=[False, True])
        # Should not crash
        svc._garbage_collector_thread()


class TestMain:
    def test_config_from_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without --config, the gateway loads $AIRUT_CONFIG."""
        config_file = tmp_path / "etc" / "airut.yaml"
        monkeypatch.setenv("AIRUT_CONFIG", str(config_file))
        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.YamlConfigSource",
            ) as mock_source,
            patch(
                "airut.gateway.service.gateway.GatewayService",
                side_effect=RuntimeError("stop here"),
            ),
        ):
            assert main([]) == 2
        mock_source.assert_called_once_with(config_file, read_only=False)

    def test_read_only_config_flag(self, tmp_path: Path) -> None:
        """--read-only-config makes the config source read-only."""
        config_file = tmp_path / "airut.yaml"
        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.YamlConfigSource",
            ) as mock_source,
            patch(
                "airut.gateway.service.gateway.GatewayService",
                side_effect=RuntimeError("stop here"),
            ),
        ):
            argv = ["--config", str(config_file), "--read-only-config"]
            assert main(argv) == 2
        mock_source.assert_called_once_with(config_file, read_only=True)

    def test_config_error(self, tmp_path: Path) -> None:
        # Create a config file so main() takes the from_source path
        config_file = tmp_path / "airut.yaml"
        config_file.write_text("x: 1")
        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.argparse.ArgumentParser"
            ) as mock_ap,
            patch(
                "airut.gateway.service.gateway.ServerConfig.from_source",
                side_effect=ValueError("missing ENV"),
            ),
            patch(
                "airut.gateway.service.gateway.YamlConfigSource",
            ),
            patch(
                "airut.gateway.service.gateway.get_config_path",
                return_value=config_file,
            ),
        ):
            mock_ap.return_value.parse_args.return_value = MagicMock(
                debug=False,
                resilient=False,
                config=None,
                read_only_config=False,
            )
            assert main() == 1

    def test_init_failure(self, tmp_path: Path) -> None:
        config_path = tmp_path / "test.yaml"
        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.argparse.ArgumentParser"
            ) as mock_ap,
            patch(
                "airut.gateway.service.gateway.YamlConfigSource",
            ),
            patch(
                "airut.gateway.service.gateway.get_config_path",
                return_value=config_path,
            ),
            patch(
                "airut.gateway.service.gateway.GatewayService",
                side_effect=RuntimeError("init fail"),
            ),
        ):
            mock_ap.return_value.parse_args.return_value = MagicMock(
                debug=False,
                resilient=False,
                config=None,
                read_only_config=False,
            )
            assert main() == 2

    def test_runtime_error(self, tmp_path: Path) -> None:
        config_path = tmp_path / "test.yaml"
        mock_svc = MagicMock()
        mock_svc.start.side_effect = RuntimeError("crash")
        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.argparse.ArgumentParser"
            ) as mock_ap,
            patch(
                "airut.gateway.service.gateway.YamlConfigSource",
            ),
            patch(
                "airut.gateway.service.gateway.get_config_path",
                return_value=config_path,
            ),
            patch(
                "airut.gateway.service.gateway.GatewayService",
                return_value=mock_svc,
            ),
            patch.dict("os.environ", {}, clear=False),
        ):
            mock_ap.return_value.parse_args.return_value = MagicMock(
                debug=False,
                resilient=False,
                config=None,
                read_only_config=False,
            )
            assert main() == 3
        mock_svc.stop.assert_called_once()

    def test_keyboard_interrupt(self, tmp_path: Path) -> None:
        config_path = tmp_path / "test.yaml"
        mock_svc = MagicMock()
        mock_svc.start.side_effect = KeyboardInterrupt
        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.argparse.ArgumentParser"
            ) as mock_ap,
            patch(
                "airut.gateway.service.gateway.YamlConfigSource",
            ),
            patch(
                "airut.gateway.service.gateway.get_config_path",
                return_value=config_path,
            ),
            patch(
                "airut.gateway.service.gateway.GatewayService",
                return_value=mock_svc,
            ),
            patch.dict("os.environ", {}, clear=False),
        ):
            mock_ap.return_value.parse_args.return_value = MagicMock(
                debug=False,
                resilient=False,
                config=None,
                read_only_config=False,
            )
            assert main() == 0
        mock_svc.stop.assert_called_once()

    def test_success(self, tmp_path: Path) -> None:
        config_path = tmp_path / "test.yaml"
        mock_svc = MagicMock()
        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.argparse.ArgumentParser"
            ) as mock_ap,
            patch(
                "airut.gateway.service.gateway.YamlConfigSource",
            ),
            patch(
                "airut.gateway.service.gateway.get_config_path",
                return_value=config_path,
            ),
            patch(
                "airut.gateway.service.gateway.GatewayService",
                return_value=mock_svc,
            ),
            patch.dict("os.environ", {}, clear=False),
        ):
            mock_ap.return_value.parse_args.return_value = MagicMock(
                debug=False,
                resilient=False,
                config=None,
                read_only_config=False,
            )
            assert main() == 0
        mock_svc.stop.assert_called_once()

    def test_debug_mode(self, tmp_path: Path) -> None:
        import logging

        config_path = tmp_path / "test.yaml"
        mock_svc = MagicMock()
        with (
            patch("airut.gateway.service.gateway.configure_logging") as mock_cl,
            patch(
                "airut.gateway.service.gateway.argparse.ArgumentParser"
            ) as mock_ap,
            patch("airut.gateway.service.gateway.YamlConfigSource"),
            patch(
                "airut.gateway.service.gateway.get_config_path",
                return_value=config_path,
            ),
            patch(
                "airut.gateway.service.gateway.GatewayService",
                return_value=mock_svc,
            ),
            patch.dict("os.environ", {}, clear=False),
        ):
            mock_ap.return_value.parse_args.return_value = MagicMock(
                debug=True,
                resilient=False,
                config=None,
                read_only_config=False,
            )
            main()

        mock_cl.assert_called_once_with(
            level=logging.DEBUG, add_secret_filter=True
        )

    def test_signal_handlers_set(self, tmp_path: Path) -> None:
        import signal as sig_mod

        config_path = tmp_path / "test.yaml"
        mock_svc = MagicMock()
        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.argparse.ArgumentParser"
            ) as mock_ap,
            patch("airut.gateway.service.gateway.YamlConfigSource"),
            patch(
                "airut.gateway.service.gateway.get_config_path",
                return_value=config_path,
            ),
            patch(
                "airut.gateway.service.gateway.GatewayService",
                return_value=mock_svc,
            ),
            patch("airut.gateway.service.gateway.signal.signal") as mock_sig,
            patch.dict("os.environ", {}, clear=False),
        ):
            mock_ap.return_value.parse_args.return_value = MagicMock(
                debug=False,
                resilient=False,
                config=None,
                read_only_config=False,
            )
            main()

        sig_calls = [c[0][0] for c in mock_sig.call_args_list]
        assert sig_mod.SIGINT in sig_calls
        assert sig_mod.SIGTERM in sig_calls
        assert sig_mod.SIGHUP in sig_calls

    def test_shutdown_handler(self, tmp_path: Path) -> None:
        """Test that the shutdown handler calls service.stop()."""
        config_path = tmp_path / "test.yaml"
        mock_svc = MagicMock()
        captured_handler = None

        def capture_signal(signum, handler):
            nonlocal captured_handler
            if signum == 2:  # SIGINT
                captured_handler = handler

        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.argparse.ArgumentParser"
            ) as mock_ap,
            patch("airut.gateway.service.gateway.YamlConfigSource"),
            patch(
                "airut.gateway.service.gateway.get_config_path",
                return_value=config_path,
            ),
            patch(
                "airut.gateway.service.gateway.GatewayService",
                return_value=mock_svc,
            ),
            patch(
                "airut.gateway.service.gateway.signal.signal",
                side_effect=capture_signal,
            ),
            patch.dict("os.environ", {}, clear=False),
        ):
            mock_ap.return_value.parse_args.return_value = MagicMock(
                debug=False,
                resilient=False,
                config=None,
                read_only_config=False,
            )
            main()

        assert captured_handler is not None
        # main() already called stop() once in the finally block;
        # reset to verify the signal handler calls it independently.
        mock_svc.stop.reset_mock()
        captured_handler(2, None)
        mock_svc.stop.assert_called_once()

    def test_resilient_flag_passed(self, tmp_path: Path) -> None:
        """Test that --resilient flag is passed to service.start()."""
        config_path = tmp_path / "test.yaml"
        mock_svc = MagicMock()
        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.argparse.ArgumentParser"
            ) as mock_ap,
            patch("airut.gateway.service.gateway.YamlConfigSource"),
            patch(
                "airut.gateway.service.gateway.get_config_path",
                return_value=config_path,
            ),
            patch(
                "airut.gateway.service.gateway.GatewayService",
                return_value=mock_svc,
            ),
            patch.dict("os.environ", {}, clear=False),
        ):
            mock_ap.return_value.parse_args.return_value = MagicMock(
                debug=False,
                resilient=True,
                config=None,
                read_only_config=False,
            )
            assert main() == 0
        mock_svc.start.assert_called_once_with(resilient=True)

    def test_config_path_override(self, tmp_path: Path) -> None:
        """--config passes the path to YamlConfigSource."""
        mock_svc = MagicMock()
        custom_path = tmp_path / "custom-airut.yaml"
        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.argparse.ArgumentParser"
            ) as mock_ap,
            patch(
                "airut.gateway.service.gateway.YamlConfigSource",
            ) as mock_source,
            patch(
                "airut.gateway.service.gateway.get_config_path",
                return_value=tmp_path / "test.yaml",
            ),
            patch(
                "airut.gateway.service.gateway.GatewayService",
                return_value=mock_svc,
            ),
            patch.dict("os.environ", {}, clear=False),
        ):
            mock_ap.return_value.parse_args.return_value = MagicMock(
                debug=False,
                resilient=False,
                config=custom_path,
                read_only_config=False,
            )
            assert main() == 0
        mock_source.assert_called_once_with(custom_path, read_only=False)

    def test_config_path_default_none(self, tmp_path: Path) -> None:
        """Without --config, uses get_config_path() default."""
        mock_svc = MagicMock()
        default_path = tmp_path / "airut.yaml"
        with (
            patch("airut.gateway.service.gateway.configure_logging"),
            patch(
                "airut.gateway.service.gateway.argparse.ArgumentParser"
            ) as mock_ap,
            patch(
                "airut.gateway.service.gateway.YamlConfigSource",
            ) as mock_source,
            patch(
                "airut.gateway.service.gateway.get_config_path",
                return_value=default_path,
            ),
            patch(
                "airut.gateway.service.gateway.GatewayService",
                return_value=mock_svc,
            ),
            patch.dict("os.environ", {}, clear=False),
        ):
            mock_ap.return_value.parse_args.return_value = MagicMock(
                debug=False,
                resilient=False,
                config=None,
                read_only_config=False,
            )
            assert main() == 0
        mock_source.assert_called_once_with(default_path, read_only=False)


class TestUpstreamDnsResolution:
    """Tests for upstream DNS auto-detection in GatewayService init."""

    def test_auto_detects_when_upstream_dns_is_none(
        self, email_config, tmp_path: Path
    ) -> None:
        """When upstream_dns is None, get_system_resolver() is called."""
        from airut.gateway.config import GlobalConfig, ServerConfig

        global_config = GlobalConfig(dashboard_enabled=False)
        assert global_config.upstream_dns is None

        server_config = ServerConfig(
            global_config=global_config, repos={"test": email_config}
        )

        with (
            patch("airut.gateway.service.repo_handler.create_adapters"),
            patch("airut.gateway.service.repo_handler.ConversationManager"),
            patch("airut.gateway.service.gateway.capture_version_info") as mv,
            patch("airut.gateway.service.gateway.TaskTracker"),
            patch("airut.gateway.service.gateway.Sandbox") as mock_sandbox,
            patch(
                "airut.gateway.service.gateway.get_system_resolver",
                return_value="192.168.1.1",
            ) as mock_resolver,
        ):
            mv.return_value = (MagicMock(git_sha="x"), MagicMock())
            GatewayService(server_config, repo_root=tmp_path)
            mock_resolver.assert_called_once()
            # Sandbox should receive the auto-detected DNS via SandboxConfig
            assert mock_sandbox.call_args[0][0].upstream_dns == "192.168.1.1"

    def test_uses_explicit_upstream_dns(
        self, email_config, tmp_path: Path
    ) -> None:
        """Explicit upstream_dns skips get_system_resolver()."""
        from airut.gateway.config import GlobalConfig, ServerConfig

        global_config = GlobalConfig(
            dashboard_enabled=False, upstream_dns="8.8.8.8"
        )
        server_config = ServerConfig(
            global_config=global_config, repos={"test": email_config}
        )

        with (
            patch("airut.gateway.service.repo_handler.create_adapters"),
            patch("airut.gateway.service.repo_handler.ConversationManager"),
            patch("airut.gateway.service.gateway.capture_version_info") as mv,
            patch("airut.gateway.service.gateway.TaskTracker"),
            patch("airut.gateway.service.gateway.Sandbox") as mock_sandbox,
            patch(
                "airut.gateway.service.gateway.get_system_resolver",
            ) as mock_resolver,
        ):
            mv.return_value = (MagicMock(git_sha="x"), MagicMock())
            GatewayService(server_config, repo_root=tmp_path)
            mock_resolver.assert_not_called()
            # Sandbox should receive the explicit DNS via SandboxConfig
            assert mock_sandbox.call_args[0][0].upstream_dns == "8.8.8.8"
            # No proxy base image configured: the Dockerfile's default
            assert mock_sandbox.call_args[0][0].proxy_base_image is None

    def test_passes_proxy_base_image(
        self, email_config, tmp_path: Path
    ) -> None:
        """The configured proxy base image reaches SandboxConfig."""
        from airut.gateway.config import GlobalConfig, ServerConfig

        global_config = GlobalConfig(
            dashboard_enabled=False,
            upstream_dns="8.8.8.8",
            proxy_base_image="localhost/proxy-base:1",
        )
        server_config = ServerConfig(
            global_config=global_config, repos={"test": email_config}
        )

        with (
            patch("airut.gateway.service.repo_handler.create_adapters"),
            patch("airut.gateway.service.repo_handler.ConversationManager"),
            patch("airut.gateway.service.gateway.capture_version_info") as mv,
            patch("airut.gateway.service.gateway.TaskTracker"),
            patch("airut.gateway.service.gateway.Sandbox") as mock_sandbox,
        ):
            mv.return_value = (MagicMock(git_sha="x"), MagicMock())
            GatewayService(server_config, repo_root=tmp_path)
            sandbox_config = mock_sandbox.call_args[0][0]
            assert sandbox_config.proxy_base_image == "localhost/proxy-base:1"

    def test_system_resolver_error_propagates(
        self, email_config, tmp_path: Path
    ) -> None:
        """SystemResolverError propagates to caller."""
        from airut.dns import SystemResolverError
        from airut.gateway.config import GlobalConfig, ServerConfig

        global_config = GlobalConfig(dashboard_enabled=False)
        server_config = ServerConfig(
            global_config=global_config, repos={"test": email_config}
        )

        with (
            patch("airut.gateway.service.repo_handler.create_adapters"),
            patch("airut.gateway.service.repo_handler.ConversationManager"),
            patch("airut.gateway.service.gateway.capture_version_info") as mv,
            patch("airut.gateway.service.gateway.TaskTracker"),
            patch("airut.gateway.service.gateway.Sandbox"),
            patch(
                "airut.gateway.service.gateway.get_system_resolver",
                side_effect=SystemResolverError("No nameserver entries found"),
            ),
        ):
            mv.return_value = (MagicMock(git_sha="x"), MagicMock())
            import pytest

            with pytest.raises(
                SystemResolverError, match="No nameserver entries"
            ):
                GatewayService(server_config, repo_root=tmp_path)


class TestProxyReadyTimeout:
    """Wiring of network.proxy_ready_timeout into the sandbox."""

    def test_passes_configured_timeout_to_sandbox(
        self, email_config, tmp_path: Path
    ) -> None:
        """The configured timeout reaches the SandboxConfig."""
        from airut.gateway.config import GlobalConfig, ServerConfig

        global_config = GlobalConfig(
            dashboard_enabled=False,
            upstream_dns="8.8.8.8",
            proxy_ready_timeout_seconds=75.0,
        )
        server_config = ServerConfig(
            global_config=global_config, repos={"test": email_config}
        )

        with (
            patch("airut.gateway.service.repo_handler.create_adapters"),
            patch("airut.gateway.service.repo_handler.ConversationManager"),
            patch("airut.gateway.service.gateway.capture_version_info") as mv,
            patch("airut.gateway.service.gateway.TaskTracker"),
            patch("airut.gateway.service.gateway.Sandbox") as mock_sandbox,
        ):
            mv.return_value = (MagicMock(git_sha="x"), MagicMock())
            GatewayService(server_config, repo_root=tmp_path)

        assert mock_sandbox.call_args[0][0].proxy_ready_timeout == 75.0


class TestChannelHealth:
    """Gateway wiring of the channel health monitor."""

    def test_boot_starts_monitor(self, email_config, tmp_path: Path) -> None:
        """Boot starts the health monitor thread."""
        from airut.gateway.service.channel_health import ChannelHealthMonitor

        svc, handler = make_service(email_config, tmp_path)
        started = threading.Event()

        def fake_start(**kwargs):
            svc._signal_shutdown()

        handler.adapters["email"].listener.start.side_effect = fake_start

        with patch.object(
            ChannelHealthMonitor,
            "run",
            side_effect=lambda self: started.set(),
            autospec=True,
        ):
            svc.start()

        assert started.wait(timeout=5)

    def test_get_channel_statuses(self, email_config, tmp_path: Path) -> None:
        """Statuses come from the repo's handler; None without one."""
        from airut.gateway.channel import ChannelHealth, ChannelStatus

        svc, handler = make_service(email_config, tmp_path)
        degraded = ChannelStatus(health=ChannelHealth.DEGRADED)
        handler.adapters["email"].listener.status = degraded

        assert svc._get_channel_statuses("test") == {"email": degraded}
        assert svc._get_channel_statuses("unknown") is None

    def test_set_repo_status_clears_error(
        self, email_config, tmp_path: Path
    ) -> None:
        """A status change drops the error recorded with the old status."""
        from airut.dashboard.tracker import RepoState, RepoStatus

        svc, _ = make_service(email_config, tmp_path)
        svc._repos_store.update(
            (
                RepoState(
                    repo_id="test",
                    status=RepoStatus.DEGRADED,
                    error_message="email: IMAP reconnecting (attempt 1): x",
                    error_type="IMAPConnectionError",
                ),
            )
        )

        svc._set_repo_status("test", RepoStatus.RELOADING)

        (state,) = svc._repos_store.get().value
        assert state.status == RepoStatus.RELOADING
        assert state.error_message is None
        assert state.error_type is None

    def test_repo_starting_without_connection_is_degraded(
        self, email_config, tmp_path: Path
    ) -> None:
        """A repo whose listener started unconnected boots DEGRADED.

        The listener keeps retrying in the background, so the repo is
        running rather than failed: the service boots even when it is
        the only repo.
        """
        from airut.dashboard.tracker import BootPhase, RepoStatus
        from airut.gateway.channel import ChannelHealth, ChannelStatus

        svc, handler = make_service(email_config, tmp_path)
        interrupt_idle(svc)
        handler.adapters["email"].listener.status = ChannelStatus(
            health=ChannelHealth.DEGRADED,
            message="IMAP reconnecting (attempt 1): Connection refused",
            error_type="IMAPConnectionError",
        )

        svc.start()

        assert svc._boot_store.get().value.phase == BootPhase.READY
        (state,) = svc._repos_store.get().value
        assert state.status == RepoStatus.DEGRADED
        assert state.error_type == "IMAPConnectionError"
        assert state.error_message == (
            "email: IMAP reconnecting (attempt 1): Connection refused"
        )
        svc.stop()
