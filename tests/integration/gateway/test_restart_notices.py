# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Integration tests for tasks interrupted by a gateway restart.

Stopping and crashing are both followed by a second gateway on the same
state directory.  A crash is simulated by restoring a copy of that
directory taken while the task was running: what a power cut leaves.
"""

import dataclasses
import shutil
import threading
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from email.message import Message
from pathlib import Path

from airut.conversation import ConversationStore
from airut.dashboard.tracker import CompletionReason, TaskStatus
from airut.gateway.service import GatewayService
from airut.gateway.service.interruption import (
    INTERRUPTED_NOTICE,
    NOT_STARTED_NOTICE,
)

from .conftest import get_message_text
from .environment import IntegrationEnvironment


#: Runs until the test creates ``killed`` in the workspace, then dies
#: like a container being torn down.
_RUN_UNTIL_KILLED = """
events = [
    generate_system_event("session-to-resume"),
    generate_assistant_event("Working"),
    generate_result_event("session-to-resume", "Done"),
]

def sync_between_events(event_num):
    if event_num == 1:
        claude = workspace.parent / 'claude'
        (claude / 'session-to-resume.jsonl').write_text('{}')
        (workspace / 'running').write_text('')
        while not (workspace / 'killed').exists():
            time.sleep(0.02)
        os._exit(137)
"""

_REPORT_SESSION = """
events = [
    generate_system_event(session_id),
    generate_result_event(session_id, f"Resumed {session_id}"),
]
"""


def _wait(condition: Callable[[], object], what: str) -> None:
    deadline = time.monotonic() + 20
    while not condition():
        assert time.monotonic() < deadline, f"Timed out waiting for {what}"
        time.sleep(0.02)


def _text(message: Message) -> str:
    return " ".join(get_message_text(message).split())


@contextmanager
def _running(env: IntegrationEnvironment) -> Generator[GatewayService]:
    """Run a gateway; stopping it kills its containers after 1 second."""
    env.config = dataclasses.replace(
        env.config,
        global_config=dataclasses.replace(
            env.config.global_config, shutdown_timeout_seconds=1
        ),
    )
    service = env.create_service()
    shutdown = service.sandbox.shutdown

    def kill_containers() -> None:
        for workspace in _workspaces(env):
            (workspace / "killed").write_text("")
        shutdown()

    service.sandbox.shutdown = kill_containers
    thread = threading.Thread(target=service.start, daemon=True)
    thread.start()
    try:
        yield service
    finally:
        service.stop()
        thread.join(timeout=10)
        assert not thread.is_alive()


def _workspaces(env: IntegrationEnvironment) -> list[Path]:
    return [
        path.parent
        for path in env.storage_dir.glob("conversations/*/workspace/running")
    ]


def _wait_for_sent(env: IntegrationEnvironment, text: str) -> Message:
    sent = env.email_server.wait_for_sent(
        lambda m: text in _text(m), timeout=20.0
    )
    assert sent is not None, f"No email saying {text!r}"
    return sent


def _journal(env: IntegrationEnvironment) -> list[Path]:
    return list((env.storage_dir.parent / "unfinished-tasks").glob("*.json"))


def test_restart_during_task_and_queued_follow_up(
    integration_env: IntegrationEnvironment,
    create_email,
    extract_conversation_id,
) -> None:
    """Nothing is sent while stopping; both users' messages get a notice.

    Replying to the notice then resumes the interrupted session.
    """
    env = integration_env
    env.email_server.inject_message(
        create_email(subject="Long task", body=_RUN_UNTIL_KILLED)
    )
    with _running(env) as service:
        ack = _wait_for_sent(env, "started working")
        conv_id = extract_conversation_id(ack["Subject"])
        _wait(lambda: _workspaces(env), "the task to run")
        env.email_server.inject_message(
            create_email(
                subject=f"Re: [ID:{conv_id}] Long task",
                body="Also this",
                message_id="<follow-up@test.local>",
            )
        )
        _wait(
            lambda: any(
                t.status is TaskStatus.PENDING
                for t in service.tracker.get_all_tasks()
            ),
            "the follow-up to queue",
        )
        env.email_server.clear_outbox()

    _wait(
        lambda: any(
            t.completion_reason is CompletionReason.INTERRUPTED
            for t in service.tracker.get_all_tasks()
        ),
        "the task to end",
    )
    assert env.email_server.get_sent_messages() == []
    assert len(_journal(env)) == 2

    with _running(env):
        notice = _wait_for_sent(env, INTERRUPTED_NOTICE)
        follow_up_notice = _wait_for_sent(env, NOT_STARTED_NOTICE)
        assert extract_conversation_id(notice["Subject"]) == conv_id
        assert follow_up_notice["In-Reply-To"] == "<follow-up@test.local>"
        _wait(lambda: not _journal(env), "the journal to empty")
        assert len(env.email_server.get_sent_messages()) == 2

        env.email_server.inject_message(
            create_email(
                subject="Re: Long task",
                body=_REPORT_SESSION,
                in_reply_to=notice["Message-ID"],
                references=[notice["Message-ID"]],
            )
        )
        _wait_for_sent(env, "Resumed session-to-resume")


def test_power_cut_during_task(
    integration_env: IntegrationEnvironment,
    create_email,
    extract_conversation_id,
    tmp_path: Path,
) -> None:
    """The session is recovered though the gateway never got to stop."""
    env = integration_env
    state_dir = env.storage_dir.parent
    image = tmp_path / "disk-image"
    env.email_server.inject_message(
        create_email(subject="Long task", body=_RUN_UNTIL_KILLED)
    )
    with _running(env):
        ack = _wait_for_sent(env, "started working")
        conv_id = extract_conversation_id(ack["Subject"])
        _wait(lambda: _workspaces(env), "the task to run")
        shutil.copytree(state_dir, image, symlinks=True)
    shutil.rmtree(state_dir)
    image.rename(state_dir)
    env.email_server.clear_outbox()
    conversation = ConversationStore(
        env.storage_dir / "conversations" / conv_id
    )
    assert conversation.get_session_id_for_resume() is None

    with _running(env):
        notice = _wait_for_sent(env, INTERRUPTED_NOTICE)

    assert extract_conversation_id(notice["Subject"]) == conv_id
    assert conversation.get_session_id_for_resume() == "session-to-resume"


def test_messages_waiting_for_a_worker(
    integration_env: IntegrationEnvironment, create_email
) -> None:
    """Messages not even authenticated yet: only real users are told."""
    env = integration_env
    for number in range(2):  # Both workers
        env.email_server.inject_message(
            create_email(subject=f"Task {number}", body=_RUN_UNTIL_KILLED)
        )
    with _running(env) as service:
        _wait(lambda: len(_workspaces(env)) == 2, "both workers to be busy")
        for sender in ("user@test.local", "stranger@test.local"):
            env.email_server.inject_message(
                create_email(subject="Waiting", body="Hi", sender=sender)
            )
        _wait(
            lambda: (
                sum(
                    t.status is TaskStatus.QUEUED
                    for t in service.tracker.get_all_tasks()
                )
                == 2
            ),
            "the messages to queue",
        )
        env.email_server.clear_outbox()

    with _running(env):
        notice = _wait_for_sent(env, NOT_STARTED_NOTICE)
        _wait(lambda: not _journal(env), "the journal to empty")

    assert notice["To"] == "user@test.local"
    assert notice["Subject"] == "Re: Waiting"
    recipients = [m["To"] for m in env.email_server.get_sent_messages()]
    assert recipients == ["user@test.local"] * 3
