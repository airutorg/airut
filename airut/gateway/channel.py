# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Channel adapter protocol and message types.

Defines the interface between the protocol-agnostic gateway core and
channel-specific implementations (email, Slack, etc.).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol


if TYPE_CHECKING:
    from airut._json_types import JsonDict
    from airut.dashboard.tracker import TodoItem


class AuthenticationError(Exception):
    """Raised when authentication or authorization fails.

    Carries structured information about the failure so the gateway
    core can update the task tracker without protocol-specific knowledge.

    Attributes:
        sender: Raw sender identifier (e.g. email From header) for
            dashboard visibility.  May be empty if the sender could
            not be determined.
        reason: Human-readable rejection reason (e.g. "sender
            authentication failed", "sender not authorized").
    """

    def __init__(self, *, sender: str = "", reason: str = "") -> None:
        self.sender = sender
        self.reason = reason
        super().__init__(reason or "authentication failed")


class ChannelSendError(Exception):
    """Raised when sending a reply through the channel fails.

    Distinguishes channel delivery failures (SMTP rate limits, Slack API
    errors) from internal processing errors so the dashboard can display
    an appropriate status.
    """


@dataclass(frozen=True)
class UndeliveredFile:
    """An outbox file a channel did not deliver with the reply.

    Attributes:
        path: The file in the outbox.
        reason: Why, for the agent (e.g. "did not fit in the 25.0MB
            email size limit").
    """

    path: Path
    reason: str


@dataclass
class ParsedMessage:
    """Protocol-agnostic parsed message.

    Produced by the channel adapter after authentication and parsing.
    The core processes this without knowing the underlying protocol.
    """

    sender: str
    """Authenticated sender identifier (email address, Slack user ID, etc.)."""

    body: str
    """Extracted message body (quotes stripped, markup converted)."""

    conversation_id: str | None
    """Existing conversation ID if this is a reply.

    None for new conversations."""

    model_hint: str | None
    """Model override from the channel (subaddressing, command, etc.).

    Only used for new conversations; ignored on resume."""

    attachments: list[str] = field(default_factory=list)
    """Filenames of attachments saved to the inbox directory by the adapter.

    The adapter writes attachment files to the conversation's inbox directory
    during authenticate_and_parse(). These files persist across conversation
    turns as part of the conversation state (the inbox directory is mounted
    into the container at /inbox). No cleanup is needed -- files accumulate
    naturally and are garbage-collected with the conversation."""

    display_title: str = ""
    """Short display title for the task tracker (e.g. email subject line,
    first line of Slack message).

    Shown on the dashboard to identify the task. If empty, the tracker
    falls back to a generic placeholder."""

    channel_context: str = ""
    """Channel-specific context instructions prepended to the prompt.
    E.g., 'User is interacting via email interface...'"""

    subject: str = ""
    """Message subject from the originating channel (e.g. email subject).

    Set only for new conversations where the subject carries user intent
    and is included in channel_context.  Empty for resumed conversations
    and for channels that have no concept of a subject (e.g. Slack)."""

    sender_display: str = ""
    """Human-readable sender identity for prompt attribution.

    Channel-formatted: email uses the raw ``From`` header (name + address),
    Slack resolves the user ID to ``DisplayName <U123>``.  Distinct from
    ``sender``, which stays the canonical trust anchor.  Falls back to
    ``sender`` when unset."""

    received_at: float = 0.0
    """Wall-clock receipt time (epoch seconds), stamped by the gateway.

    Used to render the per-message timestamp in the prompt header so a lone
    (non-coalesced) message carries a real arrival time, not compose time."""

    coalesced_entries: list[tuple[str, float, str]] = field(
        default_factory=list
    )
    """Coalesced messages as ``(sender_display, received_at, body)`` tuples.

    Populated by the gateway when several messages arrive for a conversation
    while it is busy: they merge into the single pending follow-up instead of
    queueing separately.  Each tuple is one message in arrival order.  An empty
    list means no coalescing happened — the renderer synthesizes a single entry
    from ``sender_display``/``received_at``/``body``."""

    @property
    def display_sender(self) -> str:
        """Readable sender for attribution, falling back to the canonical id."""
        return self.sender_display or self.sender

    def coalesce(self, other: ParsedMessage) -> None:
        """Merge a newly-arrived message into this pending survivor.

        Called by the gateway when ``other`` arrives for a conversation
        that already has a pending follow-up (``self``).  On the first
        merge the entry list is seeded with this message so the rendered
        prompt attributes every part of the burst; ``other`` is then
        appended.  Each entry is ``(sender_display, received_at, body)``.

        Subclasses extend this to merge channel-specific acknowledgement
        state (e.g. Slack reaction targets).
        """
        if not self.coalesced_entries:
            self.coalesced_entries.append(
                (self.display_sender, self.received_at, self.body)
            )
        self.coalesced_entries.append(
            (other.display_sender, other.received_at, other.body)
        )


@dataclass
class RawMessage[ContentT]:
    """Channel-agnostic raw message envelope.

    Wraps a channel-specific payload with standard metadata that the
    gateway core can use before authentication completes (e.g. for
    task tracker display).

    Type parameter ``ContentT`` is the channel-specific payload type
    (e.g. ``email.message.Message`` for email). The gateway core uses
    ``RawMessage[Any]``; channel adapters narrow to their concrete type.

    Attributes:
        sender: Raw sender identity as presented by the channel
            (e.g. email From header, Slack user ID). Not yet verified.
        content: Channel-specific payload (e.g. ``email.message.Message``).
        display_title: Optional display title (e.g. email subject line).
            Used by the task tracker before authentication completes.
            Falls back to a truncated ``sender`` if empty.
    """

    sender: str
    content: ContentT
    display_title: str = ""


class ChannelHealth(Enum):
    """Health state of a channel listener.

    Listeners never give up on a lost connection: they keep retrying
    while DEGRADED, so FAILED is reserved for a listener that has stopped
    and cannot recover without being restarted.  The gateway reflects
    these states in the repository status shown on the dashboard.

    Attributes:
        STARTING: Not yet connected.
        CONNECTED: Healthy, receiving messages.
        DEGRADED: Not connected, internally retrying until reconnected.
        FAILED: Hard failure, the listener has stopped.
    """

    STARTING = "starting"
    CONNECTED = "connected"
    DEGRADED = "degraded"
    FAILED = "failed"


@dataclass(frozen=True)
class ChannelStatus:
    """Current status of a channel listener.

    Attributes:
        health: Current health state.
        message: Human-readable status description
            (e.g. "IMAP reconnecting (attempt 2): Connection refused").
        error_type: Exception type name if degraded or failed.
    """

    health: ChannelHealth
    message: str = ""
    error_type: str | None = None


class ChannelConfig(Protocol):
    """Interface for channel-specific configuration.

    Channel config implementations must provide ``channel_type``,
    ``channel_info``, and ``channel_detail`` properties so the gateway
    core and dashboard can identify and display channels without
    protocol-specific knowledge.
    """

    @property
    def channel_type(self) -> str:
        """Return the channel type identifier (e.g. ``"email"``)."""
        ...

    @property
    def channel_info(self) -> str:
        """Return a short description for dashboard display."""
        ...

    @property
    def channel_detail(self) -> str:
        """Return additional detail for dashboard display (e.g. address)."""
        ...


class ChannelListener(Protocol):
    """Interface for channel-specific message listening.

    Implementations manage their own threads and connection lifecycle.
    ``start()`` may block for initial connection setup, then runs the
    message loop in a background thread. ``stop()`` blocks until
    shutdown is complete.
    """

    def start(self, submit: Callable[[RawMessage[Any]], bool]) -> None:
        """Connect to the channel and start the listener thread.

        Initial connection is synchronous and may block (e.g. IMAP
        connect with retries). The polling/IDLE loop runs in a
        background thread after the connection succeeds.

        Args:
            submit: Callback to invoke with each RawMessage. Returns
                True if the message was accepted for processing.

        Raises:
            Exception: If the initial connection fails.
        """
        ...

    def stop(self) -> None:
        """Stop listening and release all resources.

        Blocks until internal threads have terminated.  Must be safe to
        call on a listener whose ``start()`` was never called or raised,
        and to call more than once: the gateway stops every listener of
        a repo that fails to start, and may stop them again at shutdown.
        """
        ...

    @property
    def status(self) -> ChannelStatus:
        """Current health of this listener.

        Polled every few seconds by the gateway's health monitor from
        another thread, while it holds the repos store's lock.  It must
        therefore be cheap, thread-safe and non-blocking, must not take
        locks or touch gateway state, and must not raise.
        """
        ...


class TaskPhase(Enum):
    """Lifecycle phase of a message as the gateway processes it.

    Reported to the channel adapter via ``ChannelAdapter.report_phase``
    so it can surface progress in a channel-appropriate way. Only phases
    the gateway actually emits are defined; add more as call sites appear.

    Attributes:
        PREPARING: Conversation is being created or resumed (pre-run).
        RUNNING: The sandbox run has started.
        COMPLETED: The task finished successfully.
        FAILED: The task ended in an error (timeout, execution failure,
            or an internal error).
    """

    PREPARING = "preparing"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ChannelAdapter(Protocol):
    """Interface for channel-specific message handling.

    Implementations handle authentication, parsing, response delivery,
    and message listening for a specific messaging protocol (email,
    Slack, etc.).
    """

    @property
    def channel_type(self) -> str:
        """Channel type identifier, as in ``ChannelConfig``."""
        ...

    @property
    def listener(self) -> ChannelListener:
        """Channel listener for message lifecycle management."""
        ...

    def channel_context(self) -> str:
        """Return the base system prompt for this channel type.

        The string contains channel-specific instructions about
        the interface (email, Slack, etc.), formatting, tool
        limitations, and directory layout.  It does not include
        per-message details like the email subject.

        Used by ``process_message()`` to build the full prompt and
        by the scheduler to construct prompts for periodic tasks.
        """
        ...

    def authenticate_and_parse(
        self, raw_message: RawMessage[Any]
    ) -> ParsedMessage:
        """Authenticate the sender and parse the message.

        Returns a ParsedMessage if authentication and authorization
        succeed.

        Raises:
            AuthenticationError: If authentication or authorization
                fails. The exception carries ``sender`` (raw sender
                identity for dashboard visibility) and ``reason``
                (human-readable rejection reason).

        This combines authentication, authorization, and parsing into
        a single call because the details are deeply protocol-specific
        (DMARC headers, MIME structure, Slack request signatures, etc.)
        and there's no benefit to the core knowing about these
        intermediate steps.
        """
        ...

    def save_attachments(
        self, parsed: ParsedMessage, inbox_dir: Path
    ) -> list[str]:
        """Save message attachments to the inbox directory.

        Called by the core after the conversation layout is created,
        when the inbox directory is available. The adapter extracts
        attachments from whatever internal state it retains and writes
        them to ``inbox_dir``.

        Args:
            parsed: The parsed message (may be a channel-specific subclass).
            inbox_dir: Path to save attachments to.

        Returns:
            List of saved filenames (empty if no attachments).
        """
        ...

    def send_acknowledgment(
        self,
        parsed: ParsedMessage,
        conversation_id: str,
        model: str,
        dashboard_url: str | None,
    ) -> None:
        """Send a 'working on it' notification to the user."""
        ...

    def report_phase(self, parsed: ParsedMessage, phase: TaskPhase) -> None:
        """Notify the adapter that the task entered a lifecycle phase.

        The gateway reports phase transitions as it processes a message;
        each adapter decides how (or whether) to surface them. This keeps
        channel-specific presentation policy out of the gateway.

        For example, the Slack adapter shows a loading status during
        ``PREPARING`` and clears it on ``RUNNING`` (Slack locks the thread
        composer while a status is active, so scoping it to the prep
        window keeps the composer free for follow-ups during the run).
        Adapters ignore phases they do not act on; email ignores all.
        """
        ...

    def send_reply(
        self,
        parsed: ParsedMessage,
        conversation_id: str,
        response_text: str,
        usage_footer: str,
        outbox_files: list[Path],
    ) -> list[UndeliveredFile]:
        """Send the final response with optional file attachments.

        ``outbox_files`` are the files the task left in the conversation
        outbox.  Adapters deliver them but must never delete or move
        them: once this call returns, the core sets aside the files
        returned as undelivered and clears the rest of the outbox, so
        each file is sent once instead of with every later reply.  Raise
        ``ChannelSendError`` when the reply was not delivered — that
        skips the cleanup and keeps the files for the next attempt.  An
        adapter that gives up on an individual file without raising
        returns it and should also tell the user.

        Returns:
            The outbox files that were not delivered, with the reason.
        """
        ...

    def send_error(
        self,
        parsed: ParsedMessage,
        conversation_id: str | None,
        error_message: str,
    ) -> bool:
        """Send an error notification to the user.

        Returns:
            Whether it was delivered.  Failures are logged.
        """
        ...

    def send_notice(
        self,
        parsed: ParsedMessage,
        conversation_id: str | None,
        text: str,
    ) -> None:
        """Tell the user that a restart interrupted their task.

        Not presented as an error.  Also clears any sign on the channel
        that the task is still in progress.  ``parsed`` may come from
        ``load_reply_context()``.

        Raises:
            ChannelSendError: If the notice was not delivered.
        """
        ...

    def dump_raw(self, raw_message: RawMessage[Any]) -> JsonDict:
        """Serialize a message that has not been authenticated yet.

        The gateway keeps it on disk while the message is queued, so
        that a message a restart cut off can still be authenticated, and
        its sender told, after the next start.
        """
        ...

    def load_raw(self, data: JsonDict) -> RawMessage[Any]:
        """Restore a message from ``dump_raw()``."""
        ...

    def dump_reply_context(self, parsed: ParsedMessage) -> JsonDict:
        """Serialize what ``send_notice()`` needs from *parsed*.

        Leaves out the message body, which a notice does not need.
        """
        ...

    def load_reply_context(self, data: JsonDict) -> ParsedMessage:
        """Restore a bodiless message from ``dump_reply_context()``."""
        ...

    def create_plan_streamer(
        self, parsed: ParsedMessage
    ) -> PlanStreamer | None:
        """Create a plan streamer for real-time task progress.

        Returns a ``PlanStreamer`` that displays ``TodoWrite`` progress
        to the user's channel during execution.  Returns ``None`` if
        the channel does not support progress display.

        Args:
            parsed: The parsed message (used to extract channel-specific
                threading info).

        Returns:
            A ``PlanStreamer`` instance, or ``None``.
        """
        ...

    def cleanup_conversations(self, active_conversation_ids: set[str]) -> None:
        """Remove adapter state for conversations not in the active set.

        Called by the garbage collector after pruning old conversations.
        Adapters that maintain per-conversation state (e.g. thread
        mappings) should discard entries referencing conversation IDs
        not present in *active_conversation_ids*.

        Adapters without per-conversation state may implement this as
        a no-op.

        Args:
            active_conversation_ids: Conversation IDs that still exist.
                Any adapter state referencing IDs outside this set
                should be cleaned up.
        """
        ...


class PlanStreamer(Protocol):
    """Interface for showing task progress in a channel.

    Displays ``TodoWrite`` updates in real time as a progress
    indicator.  Only ``TodoWrite`` events trigger updates — individual
    tool use events (Read, Bash, etc.) are not forwarded.

    Implementations manage the message lifecycle (post lazily on
    first ``update``, finalize on completion).

    The gateway core creates a ``PlanStreamer`` per execution and passes
    it to the ``on_event`` callback.  Channels that don't support
    progress display return ``None`` from their adapter and the callback
    skips the plan streamer path.
    """

    def update(self, items: list[TodoItem]) -> None:
        """Send updated task list to the channel.

        Called on each ``TodoWrite`` event with the full (replaced)
        todo list.  Implementations should post the message lazily on
        the first call and update it in place on subsequent calls.

        Args:
            items: Complete todo list from the latest ``TodoWrite``.
        """
        ...

    def finalize(self) -> None:
        """Finalize the progress display.

        Flushes any pending debounced update.  Called when execution
        completes (success or error).  Must be safe to call even if
        ``update`` was never called (no-op in that case).
        """
        ...
