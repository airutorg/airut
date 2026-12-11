# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Shared fixtures for integration tests.

These fixtures provide the test infrastructure needed to run end-to-end
tests of the email gateway service with minimal mocking.
"""

import os
import sys
import time
import urllib.request
from collections.abc import Callable, Generator
from email import message_from_bytes
from email.message import Message
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import parseaddr
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from unittest.mock import MagicMock, patch


if TYPE_CHECKING:
    from airut.dashboard.tracker import TaskState

import pytest


# Add project root to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from airut.sandbox._proxy_ca import CA_FILENAMES
from tests import dkim_signing

from .environment import IntegrationEnvironment


@pytest.fixture(autouse=True)
def _mock_proxy_infra(tmp_path: Path):
    """Mock proxy infrastructure for integration tests.

    Creates fake mitmproxy config directory and a complete fake CA so
    that proxy and network modules work without real infrastructure.

    Also points ``AIRUT_STATE_DIR`` at ``tmp_path`` so that
    ``get_storage_dir()`` returns paths under ``tmp_path`` for test
    isolation.
    """
    confdir = tmp_path / "mitmproxy-confdir"
    confdir.mkdir(exist_ok=True)
    for name in CA_FILENAMES:
        (confdir / name).write_text(f"FAKE {name}")
    state_dir = tmp_path / "mock_podman_state"
    state_dir.mkdir(exist_ok=True)
    # Redirect the state dir to tmp_path so get_storage_dir("repo_id")
    # returns tmp_path/storage/repo_id instead of ~/.local/state/airut/repo_id
    storage_root = tmp_path / "storage"
    storage_root.mkdir(exist_ok=True)
    # Mock ClaudeBinaryCache to avoid real HTTP requests to the CDN
    mock_cache = MagicMock()
    mock_cache.ensure.return_value = (Path("/fake/claude"), "1.0.0")
    mock_cache.resolve_version.return_value = "1.0.0"
    mock_cache.prune.return_value = 0

    with (
        patch("airut.sandbox._proxy.MITMPROXY_CONFDIR", confdir),
        patch("airut.sandbox._network.MITMPROXY_CONFDIR", confdir),
        patch.dict(
            os.environ,
            {
                "MOCK_PODMAN_STATE_DIR": str(state_dir),
                "AIRUT_STATE_DIR": str(storage_root),
            },
        ),
        patch(
            "airut.gateway.service.gateway.ClaudeBinaryCache",
            return_value=mock_cache,
        ),
    ):
        yield


# Configure mock_podman for all integration tests
_project_root = Path(__file__).parent.parent.parent.parent
_mock_podman_script = Path(__file__).parent / "mock_podman_wrapper.sh"
MOCK_CONTAINER_COMMAND = str(_mock_podman_script)
# Ensure PYTHONPATH includes project root for module imports
_original_pythonpath = os.environ.get("PYTHONPATH", "")
os.environ["PYTHONPATH"] = (
    f"{_project_root}:{_original_pythonpath}"
    if _original_pythonpath
    else str(_project_root)
)
# Interpreter for mock_podman_wrapper.sh (see comment there)
os.environ["MOCK_PODMAN_PYTHON"] = sys.executable


# Enable socket access for all integration tests
# This overrides the --disable-socket from pyproject.toml
def pytest_collection_modifyitems(items):
    """Add enable_socket marker to all integration tests."""
    for item in items:
        # Only apply to tests in this directory
        if "tests/integration" in str(item.fspath):
            item.add_marker(pytest.mark.enable_socket)


@pytest.fixture
def integration_env(tmp_path: Path) -> Generator[IntegrationEnvironment]:
    """Create a complete integration test environment.

    Provides:
    - Git repository for conversations
    - Test email server (SMTP/IMAP)
    - ServerConfig configured for testing

    container_command is set to use mock_podman, which simulates podman
    and runs mock_claude for responses.

    Yields:
        IntegrationEnvironment with all components started.
    """
    # Create and start environment
    env = IntegrationEnvironment.create(
        tmp_path,
        authorized_senders=["user@test.local"],
        container_command=MOCK_CONTAINER_COMMAND,
    )

    try:
        yield env
    finally:
        # Clean up
        env.cleanup()


@pytest.fixture
def create_email() -> Callable[..., Message]:
    """Factory fixture for creating test email messages.

    Returns a function that creates email messages with the specified
    parameters. Messages include the necessary headers for processing
    by the email gateway.

    Example:
        def test_something(create_email):
            msg = create_email(
                subject="Help with task",
                body="Please do something",
                sender="user@test.local",
            )
    """

    def _create(
        subject: str,
        body: str,
        sender: str = "user@test.local",
        recipient: str = "claude@test.local",
        message_id: str | None = None,
        in_reply_to: str | None = None,
        references: list[str] | None = None,
        attachments: list[tuple[str, bytes, str]] | None = None,
        authentication_results: str | None = None,
        dkim_signed: bool = True,
        dkim_headers: tuple[str, ...] = dkim_signing.SIGNED_HEADERS,
    ) -> Message:
        """Create a test email message.

        Args:
            subject: Email subject line.
            body: Plain text body.
            sender: From address.
            recipient: To address.
            message_id: Message-ID header (auto-generated if not provided).
            in_reply_to: In-Reply-To header for threading.
            references: References header values for threading.
            attachments: List of (filename, content, mimetype) tuples.
            authentication_results: Authentication-Results header value
                (empty for none).  Defaults to the DKIM and DMARC passes
                the mail server would record for the sender's domain.
            dkim_signed: Sign the message as the sender's domain with
                the test key (see ``tests/dkim_signing.py``).
            dkim_headers: The header fields the signature covers.

        Returns:
            Email message ready for injection into test server.
        """
        if attachments:
            msg: MIMEMultipart | MIMEText = MIMEMultipart("mixed")
            msg.attach(MIMEText(body, "plain"))

            for filename, content, mimetype in attachments:
                maintype, subtype = mimetype.split("/", 1)
                part = MIMEBase(maintype, subtype)
                part.set_payload(content)
                part.add_header(
                    "Content-Disposition",
                    "attachment",
                    filename=filename,
                )
                msg.attach(part)
        else:
            msg = MIMEText(body, "plain")

        msg["From"] = sender
        msg["To"] = recipient
        msg["Subject"] = subject
        msg["Message-ID"] = (
            message_id or f"<test-{int(time.time() * 1000)}@test.local>"
        )
        if in_reply_to:
            msg["In-Reply-To"] = in_reply_to

        if references:
            msg["References"] = " ".join(references)

        # As delivered: signed by the sender's domain, then with the
        # receiving server's Authentication-Results on top.
        domain = parseaddr(sender)[1].rpartition("@")[2]
        raw = msg.as_bytes()
        if dkim_signed:
            raw = dkim_signing.sign(raw, domain, headers=dkim_headers)
        if authentication_results is None:
            authentication_results = (
                f"test.local; dkim=pass header.d={domain};"
                f" dmarc=pass header.from={domain}; spf=pass"
            )
        if authentication_results:
            header = f"Authentication-Results: {authentication_results}\n"
            raw = header.encode() + raw
        return message_from_bytes(raw)

    return _create


@pytest.fixture
def wait_for_response(
    integration_env: IntegrationEnvironment,
) -> Callable[..., Message]:
    """Fixture that provides a helper to wait for email responses.

    Returns a function that waits for a response email matching
    the given criteria.

    Example:
        def test_something(integration_env, wait_for_response):
            # Send email and wait for response
            response = wait_for_response(
                lambda m: "started working" in get_message_text(m).lower()
            )
    """

    def _wait(
        predicate: Callable[[Message], bool] | None = None,
        timeout: float = 30.0,
    ) -> Message:
        """Wait for a response email.

        Args:
            predicate: Function to match messages.
            timeout: Maximum time to wait.

        Returns:
            The matching message.

        Raises:
            TimeoutError: If no matching message arrives within timeout.
        """
        msg = integration_env.email_server.wait_for_sent(predicate, timeout)
        if msg is None:
            raise TimeoutError(f"No matching email received within {timeout}s")
        return msg

    return _wait


@pytest.fixture
def extract_conversation_id() -> Callable[[str], str | None]:
    """Fixture that provides a helper to extract conversation ID from subject.

    Returns a function that extracts the [ID:xxxxxxxx] pattern from
    email subjects.
    """
    import re

    def _extract(subject: str) -> str | None:
        """Extract conversation ID from subject line.

        Args:
            subject: Email subject line.

        Returns:
            The 8-character hex conversation ID, or None if not found.
        """
        match = re.search(r"\[ID:([a-f0-9]{8})\]", subject, re.IGNORECASE)
        return match.group(1) if match else None

    return _extract


@pytest.fixture
def slack_env(tmp_path: Path) -> Generator[IntegrationEnvironment]:
    """Create a Slack-only integration test environment.

    Provides:
    - Git repository for conversations
    - TestSlackServer (fake Slack Web API + Socket Mode)
    - ServerConfig with Slack channel

    The ``create_adapters`` factory is patched so that
    ``SlackChannelConfig`` is handled by building an adapter with
    the test server's fake ``WebClient`` and a fake listener whose
    ``submit`` callback feeds into the ``TestSlackServer``.

    Yields:
        IntegrationEnvironment with ``slack_server`` set.
    """
    env = IntegrationEnvironment.create_slack(
        tmp_path,
        container_command=MOCK_CONTAINER_COMMAND,
    )

    try:
        with patch(
            "airut.gateway.service.repo_handler.create_adapters",
            new=_create_slack_adapter_factory(env),
        ):
            yield env
    finally:
        env.cleanup()


def _create_slack_adapter_factory(
    env: IntegrationEnvironment,
):
    """Build a patched ``create_adapters`` that uses test fakes.

    Returns a function with the same signature as
    ``airut.gateway.service.adapter_factory.create_adapters`` but
    constructs the ``SlackChannelAdapter`` with the test server's
    ``FakeWebClient`` and a ``SlackChannelListener`` wired to the
    ``FakeSocketModeHandler``.
    """
    from airut.gateway.channel import ChannelAdapter
    from airut.gateway.config import EmailChannelConfig, RepoServerConfig
    from airut.gateway.email.adapter import EmailChannelAdapter
    from airut.gateway.slack.adapter import SlackChannelAdapter
    from airut.gateway.slack.authorizer import SlackAuthorizer
    from airut.gateway.slack.config import SlackChannelConfig
    from airut.gateway.slack.listener import SlackChannelListener
    from airut.gateway.slack.thread_store import SlackThreadStore

    assert env.slack_server is not None
    slack_server = env.slack_server

    def create_adapters(config: RepoServerConfig) -> dict[str, ChannelAdapter]:
        from airut.gateway.config import get_storage_dir

        adapters: dict[str, ChannelAdapter] = {}
        for channel_type, channel_config in config.channels.items():
            if isinstance(channel_config, EmailChannelConfig):
                adapters[channel_type] = EmailChannelAdapter.from_config(
                    channel_config, repo_id=config.repo_id
                )
            elif isinstance(channel_config, SlackChannelConfig):
                # slack_server provides test fakes (FakeWebClient,
                # FakeSocketModeHandler) that satisfy the runtime
                # interface but are not subclasses of the SDK types.
                client = cast("Any", slack_server.web_client)
                authorizer = SlackAuthorizer(
                    client=client,
                    rules=channel_config.authorized,
                )
                state_dir = get_storage_dir(config.repo_id)
                thread_store = SlackThreadStore(state_dir)

                from slack_bolt import App

                app = App(
                    token=channel_config.bot_token,
                    token_verification_enabled=False,
                    ssl_check_enabled=False,
                )
                listener = SlackChannelListener(
                    channel_config,
                    thread_store,
                    authorizer,
                    app=app,
                    handler_factory=lambda: cast("Any", slack_server.handler),
                )

                adapter = SlackChannelAdapter(
                    config=channel_config,
                    client=client,
                    authorizer=authorizer,
                    thread_store=thread_store,
                    slack_listener=listener,
                    repo_id=config.repo_id,
                )
                adapters[channel_type] = adapter

                # Wire the submit callback from the listener to
                # the test server so inject_user_message() works.
                original_start = listener.start

                def patched_start(submit, _original=original_start):
                    slack_server.set_submit_callback(submit)
                    _original(submit)

                listener.start = patched_start
            else:
                raise ValueError(
                    f"Unknown channel config: {type(channel_config).__name__}"
                )
        return adapters

    return create_adapters


def slack_download_patch(url_to_content: dict[str, bytes]):
    """Patch the Slack adapter's ``urlopen`` to serve canned per-URL content."""

    def fake_urlopen(
        req: urllib.request.Request, *args: object, **kwargs: object
    ) -> MagicMock:
        resp = MagicMock()
        resp.read.return_value = url_to_content[req.full_url]
        resp.__enter__ = lambda s: s
        resp.__exit__ = MagicMock(return_value=False)
        return resp

    return patch(
        "airut.gateway.slack.adapter.urllib.request.urlopen",
        side_effect=fake_urlopen,
    )


def find_task_for_conversation(tracker, conv_id: str):
    """Find the most recent task for a conversation.

    Uses ``get_tasks_for_conversation`` to look up tasks by
    ``conversation_id`` since the tracker is keyed by ``task_id``
    (which tests cannot predict).

    Args:
        tracker: TaskTracker instance.
        conv_id: Conversation ID to look up.

    Returns:
        The most recent TaskState for the conversation, or None.
    """
    tasks = tracker.get_tasks_for_conversation(conv_id)
    return tasks[0] if tasks else None


def wait_for_conv_completion(
    tracker,
    conv_id: str,
    timeout: float = 10.0,
) -> "TaskState | None":
    """Wait for the most recent task in a conversation to complete.

    Polls ``get_tasks_for_conversation`` until the newest task reaches
    COMPLETED status, using the tracker's version clock for efficient
    wakeups.

    Args:
        tracker: TaskTracker instance.
        conv_id: Conversation ID to wait for.
        timeout: Maximum seconds to wait.

    Returns:
        The completed TaskState, or None on timeout.
    """
    deadline = time.monotonic() + timeout
    while True:
        tasks = tracker.get_tasks_for_conversation(conv_id)
        if tasks and tasks[0].status.value == "completed":
            return tasks[0]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            # Return whatever we have
            return tasks[0] if tasks else None
        time.sleep(min(0.03, remaining))


def wait_for_task(
    tracker,
    predicate: "Callable[[TaskState], bool]",
    timeout: float = 10.0,
) -> "TaskState | None":
    """Wait for any task matching *predicate* to appear in the tracker.

    Polls ``get_all_tasks()`` until a task satisfying *predicate* is
    found, using short sleeps between polls.

    Args:
        tracker: TaskTracker instance.
        predicate: Function that returns True for the desired task.
        timeout: Maximum seconds to wait.

    Returns:
        The first matching TaskState, or None on timeout.
    """
    deadline = time.monotonic() + timeout
    while True:
        for task in tracker.get_all_tasks():
            if predicate(task):
                return task
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        time.sleep(min(0.03, remaining))


def wait_for_boot(
    service,
    timeout: float = 15.0,
) -> None:
    """Wait for the service to finish booting (READY or FAILED).

    Polls ``_boot_store`` until the boot phase leaves STARTING.
    Suitable for tests where partial failures are expected (some
    repos live, others failed) so ``BootPhase.READY`` is still
    reached.

    Args:
        service: GatewayService instance.
        timeout: Maximum seconds to wait.

    Raises:
        TimeoutError: If boot does not complete within *timeout*.
    """
    from airut.dashboard.tracker import BootPhase

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        boot = service._boot_store.get().value
        if boot.phase in (BootPhase.READY, BootPhase.FAILED):
            return
        time.sleep(0.05)
    raise TimeoutError(f"Service did not finish booting within {timeout}s")


def get_message_text(msg: Message) -> str:
    """Extract text content from an email message.

    Handles both simple text messages and multipart messages.
    """
    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            content_type = part.get_content_type()
            if content_type == "text/plain":
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    parts.append(payload.decode("utf-8", errors="replace"))
        return "\n".join(parts)
    else:
        payload = msg.get_payload(decode=True)
        if isinstance(payload, bytes):
            return payload.decode("utf-8", errors="replace")
        return str(payload) if payload else ""


def get_message_attachments(msg: Message) -> list[tuple[str, bytes]]:
    """Extract attachments from email message.

    Args:
        msg: Email message (MIMEMultipart or similar).

    Returns:
        List of (filename, content) tuples for attachments.
    """
    attachments: list[tuple[str, bytes]] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_disposition() == "attachment":
                filename = part.get_filename()
                if filename:
                    payload = part.get_payload(decode=True)
                    if isinstance(payload, bytes) and payload:
                        attachments.append((filename, payload))
    return attachments


# ------------------------------------------------------------------ #
# Gate mock helpers (deterministic task timing control)
# ------------------------------------------------------------------ #


def gate_mock(gate_dir: str) -> str:
    """Return mock code that blocks until a gate file is written.

    The mock writes ``<gate_dir>/ready`` when it starts blocking,
    and polls for ``<gate_dir>/release`` to continue.  This lets
    tests control task duration deterministically instead of using
    ``time.sleep()``.
    """
    return f"""
events = [
    generate_system_event(session_id),
    generate_assistant_event("Working..."),
    generate_result_event(session_id, "Done"),
]

def sync_between_events(event_num):
    if event_num == 1:
        gate = Path("{gate_dir}")
        gate.mkdir(parents=True, exist_ok=True)
        (gate / "ready").write_text("1")
        while not (gate / "release").exists():
            time.sleep(0.05)
"""


def wait_for_gate(gate_dir: Path, timeout: float = 15.0) -> None:
    """Wait until the gate mock writes its ready file."""
    ready = gate_dir / "ready"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ready.exists():
            return
        time.sleep(0.05)
    raise TimeoutError(f"Gate ready file not created within {timeout}s")


def release_gate(gate_dir: Path) -> None:
    """Signal the gate mock to continue and complete."""
    gate_dir.mkdir(parents=True, exist_ok=True)
    (gate_dir / "release").write_text("1")


# ------------------------------------------------------------------ #
# Config reload helpers
# ------------------------------------------------------------------ #


def wait_for_service_ready(service, timeout: float = 15.0) -> None:
    """Wait for the service to boot successfully.

    Unlike ``wait_for_boot`` (which accepts FAILED), this raises
    ``RuntimeError`` if boot fails — use when boot must succeed.
    """
    from airut.dashboard.tracker import BootPhase

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        boot = service._boot_store.get().value
        if boot.phase == BootPhase.READY:
            return
        if boot.phase == BootPhase.FAILED:
            raise RuntimeError(f"Service boot failed: {boot.error_message}")
        time.sleep(0.05)
    raise TimeoutError(f"Service did not boot within {timeout}s")


def wait_for_reload(service, generation: int, timeout: float = 5.0) -> None:
    """Wait until config_generation > *generation*.

    Uses the service's ``_reload_condition`` for instant wakeup
    instead of polling.
    """
    with service._reload_condition:
        if not service._reload_condition.wait_for(
            lambda: service._config_generation > generation, timeout
        ):
            raise TimeoutError(
                f"Config reload did not complete within {timeout}s "
                f"(generation={service._config_generation}, "
                f"expected>{generation})"
            )


def config_to_yaml(env: IntegrationEnvironment) -> dict:
    """Convert an IntegrationEnvironment to a YAML-serializable dict."""
    from airut.gateway.config import EmailChannelConfig

    gc = env.config.global_config
    result: dict = {
        "container_command": gc.container_command,
        "execution": {
            "max_concurrent": gc.max_concurrent_executions,
            "shutdown_timeout": gc.shutdown_timeout_seconds,
        },
        "dashboard": {
            "enabled": gc.dashboard_enabled,
            "host": gc.dashboard_host,
            "port": gc.dashboard_port,
        },
        "repos": {},
    }
    for repo_id, repo_cfg in env.config.repos.items():
        repo_dict: dict = {
            "repo_url": repo_cfg.git_repo_url,
            "model": repo_cfg.model,
        }
        if repo_cfg.effort is not None:
            repo_dict["effort"] = repo_cfg.effort
        if repo_cfg.secrets:
            repo_dict["secrets"] = dict(repo_cfg.secrets)
        email_cfg = repo_cfg.channels.get("email")
        if email_cfg is not None:
            assert isinstance(email_cfg, EmailChannelConfig)
            repo_dict["email"] = {
                "account": {
                    "username": email_cfg.account.username,
                    "password": email_cfg.account.password,
                    "from": email_cfg.account.from_address,
                },
                "imap": {
                    "server": email_cfg.imap.server,
                    "port": email_cfg.imap.port,
                    "use_idle": email_cfg.imap.use_idle,
                    "poll_interval": email_cfg.imap.poll_interval,
                },
                "smtp": {
                    "server": email_cfg.smtp.server,
                    "port": email_cfg.smtp.port,
                    "require_auth": email_cfg.smtp.require_auth,
                },
                "auth": {
                    "authorized_senders": list(
                        email_cfg.auth.authorized_senders
                    ),
                    "trusted_authserv_id": email_cfg.auth.trusted_authserv_id,
                },
            }
        result["repos"][repo_id] = repo_dict
    return result
