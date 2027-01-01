# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Email channel adapter.

Implements the ChannelAdapter protocol for email, wrapping sender
authentication (DMARC and DKIM), MIME parsing, and SMTP reply delivery.
"""

from __future__ import annotations

import base64
import logging
from dataclasses import dataclass, field
from email.message import Message
from pathlib import Path
from typing import NoReturn, cast

from airut._json_types import JsonDict
from airut.gateway.channel import (
    AuthenticationError,
    ChannelAdapter,
    ChannelSendError,
    ParsedMessage,
    PlanStreamer,
    RawMessage,
    TaskPhase,
    UndeliveredFile,
)
from airut.gateway.config import EmailChannelConfig
from airut.gateway.email.authorization import SenderAuthorizer
from airut.gateway.email.channel_listener import EmailChannelListener
from airut.gateway.email.composer import attachment_budget
from airut.gateway.email.incoming import IncomingEmail
from airut.gateway.email.parsing import (
    decode_subject,
    extract_attachments,
    extract_body,
    extract_conversation_id,
    extract_conversation_id_from_headers,
    extract_model_from_address,
    read_outbox_files,
)
from airut.gateway.email.recipient import addressed_to, channel_addresses
from airut.gateway.email.responder import (
    EmailResponder,
    SMTPSendError,
    generate_message_id,
)
from airut.gateway.email.security import SenderAuthenticator
from airut.units import MB, format_size


logger = logging.getLogger(__name__)

#: How much of a rejected message's From and Message-ID is shown.
_SHOWN_HEADER_LENGTH = 200


@dataclass
class EmailParsedMessage(ParsedMessage):
    """Email-specific parsed message with threading state.

    Carries the additional fields needed for constructing email replies
    (Message-ID references, decoded subject). The core treats this as
    a plain ParsedMessage; the adapter downcasts when sending replies.
    """

    original_message_id: str | None = None
    """Message-ID of the incoming email for In-Reply-To."""

    original_references: list[str] = field(default_factory=list)
    """References header values for threading."""

    decoded_subject: str = ""
    """Decoded subject line for reply construction."""

    _raw_messages: list[Message] = field(default_factory=list, repr=False)
    """Raw email messages retained for deferred attachment extraction.

    Seeded with the incoming email by authenticate_and_parse() and extended
    with each coalesced follow-up's email by coalesce(), so attachments on
    messages that merge into a busy conversation are saved too.  Consumed by
    save_attachments().  Not part of the public ParsedMessage interface."""

    def coalesce(self, other: ParsedMessage) -> None:
        """Merge a follow-up, also retaining its email for attachments.

        Attachments are extracted from the raw email after the conversation
        layout exists; without carrying the merged messages' emails here, a
        follow-up that coalesces into a busy conversation would lose its
        attachments (only the survivor's would be saved).
        """
        super().coalesce(other)
        if isinstance(other, EmailParsedMessage):
            self._raw_messages.extend(other._raw_messages)


class EmailChannelAdapter(ChannelAdapter):
    """ChannelAdapter implementation for email (IMAP/SMTP).

    Wraps SenderAuthenticator, SenderAuthorizer, email parsing functions,
    EmailListener, and EmailResponder behind the ChannelAdapter interface.
    """

    def __init__(
        self,
        config: EmailChannelConfig,
        authenticator: SenderAuthenticator,
        authorizer: SenderAuthorizer,
        responder: EmailResponder,
        listener: EmailChannelListener | None = None,
        *,
        repo_id: str,
    ) -> None:
        self._config = config
        self._repo_id = repo_id
        self._authenticator = authenticator
        self._authorizer = authorizer
        self._responder = responder
        self._listener = listener
        self._channel_addresses = channel_addresses(config.account)
        if config.auth.require_channel_recipient and not (
            self._channel_addresses
        ):
            logger.warning(
                "Repo '%s': email.account.from (%r) and username hold no "
                "address to look for in To and Cc, so every message will "
                "be rejected as not addressed to this channel",
                repo_id,
                config.account.from_address,
            )

    @classmethod
    def from_config(
        cls, config: EmailChannelConfig, *, repo_id: str
    ) -> EmailChannelAdapter:
        """Create an adapter with all email components from config.

        Constructs the authenticator, authorizer, responder, and listener
        internally. This is the primary factory for production use.

        Args:
            config: Email channel configuration.
            repo_id: Repository identifier (used for log messages).

        Returns:
            Fully configured EmailChannelAdapter.
        """
        return cls(
            config=config,
            authenticator=SenderAuthenticator(
                config.auth.trusted_authserv_id,
                dkim_verification=config.auth.dkim_verification,
                allow_internal_auth_fallback=(
                    config.auth.microsoft_internal_fallback
                ),
            ),
            authorizer=SenderAuthorizer(config.auth.authorized_senders),
            responder=EmailResponder(config),
            listener=EmailChannelListener(config, repo_id=repo_id),
            repo_id=repo_id,
        )

    @property
    def channel_type(self) -> str:
        """Channel type identifier."""
        return self._config.channel_type

    @property
    def listener(self) -> EmailChannelListener:
        """Email channel listener for message lifecycle management.

        Raises:
            RuntimeError: If adapter was created without a listener.
        """
        if self._listener is None:
            raise RuntimeError("EmailChannelAdapter created without a listener")
        return self._listener

    @property
    def responder(self) -> EmailResponder:
        """Expose responder for low-level SMTP access."""
        return self._responder

    def channel_context(self) -> str:
        """Return the base system prompt for the email channel.

        This is the standard set of instructions about the email
        interface, formatting, tool limitations, and directory layout
        that applies to every email-delivered task — both interactive
        messages and scheduled tasks.
        """
        limit = self._config.smtp.max_message_size_mb * MB
        return (
            "User is interacting with this session via email interface "
            "and will receive your last reply as email. "
            "After the reply, everything not in /workspace, /inbox, "
            "and /storage is reset. "
            "Markdown formatting is supported in your responses. "
            "To send files back to the user, place them in the "
            "/outbox directory root (no subdirectories). "
            "Files in /outbox must total under "
            f"{format_size(attachment_budget(limit))} to fit the "
            f"{format_size(limit)} email size limit once encoded; files "
            "that do not fit are left out of the reply. "
            "Use /storage to persist files across messages.\n\n"
            "IMPORTANT: AskUserQuestion and plan mode tools "
            "(EnterPlanMode/ExitPlanMode) do not work over email "
            "interface. If you need clarification, include questions in "
            "your response text and the user will reply via email."
        )

    def authenticate_and_parse(
        self, raw_message: RawMessage[IncomingEmail]
    ) -> EmailParsedMessage:
        """Authenticate and authorize the sender, and parse the email.

        Authentication's header checks run first, then authorization,
        then Airut's own DKIM verification (which looks up keys in DNS).
        The message's header fields are then read from those
        ``SenderAuthenticator.verified_headers`` returns (with Airut's
        own verification, those the signature covers); its body, as its
        MIME fields say.

        Args:
            raw_message: RawMessage wrapping the fetched email.

        Returns:
            EmailParsedMessage if authenticated and authorized.

        Raises:
            AuthenticationError: If sender authentication (DMARC,
                DKIM) or authorization fails, or the message is not
                addressed to the channel.
        """
        email = raw_message.content
        email_msg = email.message
        authenticated_sender, headers = self._authenticate(email)
        # The raw From header: for display only.  Replies go to the
        # authenticated address, since the header may name others.
        sender = str(headers.get("From", ""))

        # Extract conversation ID: headers first, then subject fallback
        subject = decode_subject(headers)
        references = headers.get("References", "").split()
        in_reply_to = headers.get("In-Reply-To")
        conv_id = extract_conversation_id_from_headers(
            references, in_reply_to
        ) or extract_conversation_id(subject)

        # Extract model from To address (e.g., airut+opus@domain.com)
        to_address = headers.get("To", "")
        model_hint = extract_model_from_address(to_address)

        # Extract body (HTML quotes stripped)
        clean_body = extract_body(email_msg)

        # Build channel context from the shared base
        ctx = self.channel_context()

        # Include subject in channel context for new conversations
        # so Claude can see the email subject line as context.
        if not conv_id and subject:
            ctx += f"\n\nSubject: {subject}"

        # Expose subject on ParsedMessage for protocol-agnostic checks
        # (e.g. allowing empty body when subject carries the request).
        msg_subject = subject if not conv_id and subject else ""

        # A Header object, not text, if it has undecodable 8-bit bytes
        message_id = headers.get("Message-ID")

        return EmailParsedMessage(
            sender=authenticated_sender,
            sender_display=sender,
            body=clean_body,
            conversation_id=conv_id,
            model_hint=model_hint,
            display_title=subject or "(no subject)",
            channel_context=ctx,
            subject=msg_subject,
            original_message_id=None if message_id is None else str(message_id),
            original_references=references,
            decoded_subject=subject,
            _raw_messages=[email_msg],
        )

    def _authenticate(self, email: IncomingEmail) -> tuple[str, Message]:
        """Authenticate and authorize the sender of *email*.

        Header checks first, then authorization, then Airut's own DKIM
        verification, which looks up keys in DNS and so runs only for
        senders who are allowed, then — with
        ``require_channel_recipient`` — the check that the verified To
        or Cc names the channel.

        Returns:
            The authenticated sender address, and the header fields to
            act on (see ``SenderAuthenticator.verified_headers``).

        Raises:
            AuthenticationError: If any of the steps fails.
        """
        sender = self._authenticator.authenticate(email)
        if sender is None:
            self._reject(email, "sender authentication failed")
        if not self._authorizer.is_authorized(sender):
            self._reject(email, "sender not authorized")
        headers = self._authenticator.verified_headers(email, sender)
        if headers is None:
            self._reject(email, "sender authentication failed")
        if self._config.auth.require_channel_recipient and not addressed_to(
            headers, self._channel_addresses
        ):
            self._reject(email, "not addressed to this channel")
        return sender, headers

    def _reject(self, email: IncomingEmail, reason: str) -> NoReturn:
        """Log the rejection of *email* and raise ``AuthenticationError``.

        A rejected message's headers may be arbitrarily long; the log and
        the dashboard show only their start.
        """
        shown_sender = str(email.message.get("From", ""))
        shown_sender = shown_sender[:_SHOWN_HEADER_LENGTH]
        message_id = str(email.message.get("Message-ID", ""))
        logger.warning(
            "Repo '%s': rejecting message from %s (%s; Message-ID: %s)",
            self._repo_id,
            shown_sender,
            reason,
            message_id[:_SHOWN_HEADER_LENGTH],
        )
        raise AuthenticationError(sender=shown_sender, reason=reason)

    def save_attachments(
        self, parsed: ParsedMessage, inbox_dir: Path
    ) -> list[str]:
        """Extract and save email attachments to the inbox directory.

        Called by the core after conversation setup, when the inbox
        directory is available.

        Args:
            parsed: Parsed message (must be an EmailParsedMessage).
            inbox_dir: Path to save attachments to.

        Returns:
            List of saved filenames across the triggering email and any
            coalesced follow-ups, in arrival order.
        """
        assert isinstance(parsed, EmailParsedMessage)
        saved: list[str] = []
        for message in parsed._raw_messages:
            saved.extend(extract_attachments(message, inbox_dir))
        return saved

    def send_acknowledgment(
        self,
        parsed: ParsedMessage,
        conversation_id: str,
        model: str,
        dashboard_url: str | None,
    ) -> None:
        """Send email acknowledgment for new conversations."""
        assert isinstance(parsed, EmailParsedMessage)

        subject, references_list = self._build_reply_headers(
            parsed, conversation_id
        )

        body = "I've started working on this and will reply shortly."
        if dashboard_url:
            task_url = f"{dashboard_url}/conversation/{conversation_id}"
            # A markdown autolink: a link in HTML, and the conventional
            # <...> delimiters around a URL in plain text.
            body = f"{body} See progress at <{task_url}>"

        outgoing_message_id = generate_message_id(
            conversation_id, self._config.account.from_address
        )

        try:
            self._responder.send_reply(
                to=parsed.sender,
                subject=subject,
                body=body,
                in_reply_to=parsed.original_message_id,
                references=references_list,
                message_id=outgoing_message_id,
            )
            logger.info(
                "Sent acknowledgment to %s for conversation %s",
                parsed.sender,
                conversation_id,
            )
        except SMTPSendError as e:
            logger.warning("Failed to send acknowledgment (non-fatal): %s", e)

    def report_phase(self, parsed: ParsedMessage, phase: TaskPhase) -> None:
        """No-op: email has no live status indicator."""

    def send_reply(
        self,
        parsed: ParsedMessage,
        conversation_id: str,
        response_text: str,
        usage_footer: str,
        outbox_files: list[Path],
    ) -> list[UndeliveredFile]:
        """Send email reply with response text and attachments."""
        assert isinstance(parsed, EmailParsedMessage)

        subject, references_list = self._build_reply_headers(
            parsed, conversation_id
        )

        outgoing_message_id = generate_message_id(
            conversation_id, self._config.account.from_address
        )

        def send() -> list[UndeliveredFile]:
            return self._send_with_outbox(
                to=parsed.sender,
                subject=subject,
                body=response_text,
                footer=usage_footer,
                outbox_files=outbox_files,
                message_id=outgoing_message_id,
                in_reply_to=parsed.original_message_id,
                references=references_list,
            )

        try:
            return send()
        except SMTPSendError as e:
            logger.error("Failed to send reply: %s", e)
            # Retry once
            logger.info("Retrying SMTP send...")
            try:
                return send()
            except SMTPSendError as retry_error:
                logger.critical("SMTP retry failed: %s", retry_error)
                raise ChannelSendError(str(retry_error)) from retry_error

    def send_error(
        self,
        parsed: ParsedMessage,
        conversation_id: str | None,
        error_message: str,
    ) -> bool:
        """Send error notification email."""
        assert isinstance(parsed, EmailParsedMessage)

        subject, references_list = self._build_reply_headers(
            parsed, conversation_id
        )

        try:
            self._responder.send_reply(
                to=parsed.sender,
                subject=subject,
                body=error_message,
                in_reply_to=parsed.original_message_id,
                references=references_list,
            )
        except SMTPSendError as e:
            logger.error("Failed to send error reply: %s", e)
            return False
        return True

    def send_notice(
        self,
        parsed: ParsedMessage,
        conversation_id: str | None,
        text: str,
    ) -> None:
        """Send an interruption notice as a reply to the message."""
        assert isinstance(parsed, EmailParsedMessage)

        subject, references_list = self._build_reply_headers(
            parsed, conversation_id
        )
        if parsed.original_message_id is None:
            # A scheduled run: this email starts the thread.
            subject = subject.removeprefix("Re: ")

        try:
            self._responder.send_reply(
                to=parsed.sender,
                subject=subject,
                body=text,
                in_reply_to=parsed.original_message_id,
                references=references_list,
                message_id=(
                    generate_message_id(
                        conversation_id, self._config.account.from_address
                    )
                    if conversation_id
                    else None
                ),
            )
        except SMTPSendError as e:
            raise ChannelSendError(str(e)) from e

    def dump_raw(self, raw_message: RawMessage[IncomingEmail]) -> JsonDict:
        """Serialize a fetched email, byte for byte (DKIM covers them)."""
        return {
            "sender": raw_message.sender,
            "display_title": raw_message.display_title,
            "email": base64.b64encode(raw_message.content.raw).decode(),
        }

    def load_raw(self, data: JsonDict) -> RawMessage[IncomingEmail]:
        """Restore an email from ``dump_raw()``."""
        return RawMessage(
            sender=cast(str, data["sender"]),
            content=IncomingEmail.parse(
                base64.b64decode(cast(str, data["email"]))
            ),
            display_title=cast(str, data["display_title"]),
        )

    def dump_reply_context(self, parsed: ParsedMessage) -> JsonDict:
        """Serialize the recipient and threading headers of a reply."""
        assert isinstance(parsed, EmailParsedMessage)
        return {
            "to": parsed.sender,
            "subject": parsed.decoded_subject,
            "message_id": parsed.original_message_id,
            "references": list(parsed.original_references),
        }

    def load_reply_context(self, data: JsonDict) -> EmailParsedMessage:
        """Restore a bodiless email from ``dump_reply_context()``."""
        return EmailParsedMessage(
            sender=cast(str, data["to"]),
            body="",
            conversation_id=None,
            model_hint=None,
            original_message_id=cast(str | None, data["message_id"]),
            original_references=cast(list[str], data["references"]),
            decoded_subject=cast(str, data["subject"]),
        )

    def send_new_message(
        self,
        to: str,
        subject: str,
        body: str,
        conversation_id: str,
        outbox_files: list[Path],
        footer: str,
    ) -> list[UndeliveredFile]:
        """Send a new (non-reply) email and register for reply routing.

        Used by scheduled tasks to deliver results. The Message-ID embeds
        the conversation ID so replies route back through the normal
        interactive flow.

        Args:
            to: Recipient email address.
            subject: Email subject line.
            body: Markdown-formatted body text.
            conversation_id: Conversation ID for Message-ID encoding.
            outbox_files: Files to attach, as for ``send_reply``.
            footer: Usage summary, set in italics after the body (and
                after any note about attachments too large to send), or
                empty.

        Returns:
            The outbox files that were not delivered, with the reason.
        """
        return self._send_with_outbox(
            to=to,
            subject=subject,
            body=body,
            footer=footer,
            outbox_files=outbox_files,
            message_id=generate_message_id(
                conversation_id, self._config.account.from_address
            ),
        )

    def _send_with_outbox(
        self,
        *,
        to: str,
        subject: str,
        body: str,
        footer: str,
        outbox_files: list[Path],
        message_id: str,
        in_reply_to: str | None = None,
        references: list[str] | None = None,
    ) -> list[UndeliveredFile]:
        """Send an email with the outbox files attached.

        Removing the files once delivered is the core's job (see
        ``ChannelAdapter.send_reply``), so that every channel behaves
        the same.

        Returns:
            The files that could not be read or were left out of the
            email for its size, with the reason.

        Raises:
            SMTPSendError: If sending fails.
        """
        outbox = read_outbox_files(outbox_files)
        if outbox.attachments:
            logger.info(
                "Attaching %d files from outbox: %s",
                len(outbox.attachments),
                ", ".join(name for name, _ in outbox.attachments),
            )
        # The core clears the outbox once delivery finishes, so name the
        # files that could not be attached instead of losing them
        # silently.
        unreadable_note = outbox.unreadable_note()
        if unreadable_note:
            body = f"{body}\n\n{unreadable_note}"

        left_out = self._responder.send_reply(
            to=to,
            subject=subject,
            body=body,
            in_reply_to=in_reply_to,
            references=references,
            attachments=outbox.attachments or None,
            message_id=message_id,
            footer=footer,
        )

        by_name = {path.name: path for path in outbox_files}
        return [
            UndeliveredFile(by_name[name], "could not be read")
            for name in outbox.unreadable
        ] + [
            UndeliveredFile(by_name[name], reason)
            for name, reason in left_out.items()
        ]

    def create_plan_streamer(
        self, parsed: ParsedMessage
    ) -> PlanStreamer | None:
        """Email does not support plan streaming."""
        return None

    def cleanup_conversations(self, active_conversation_ids: set[str]) -> None:
        """No-op: email adapter has no per-conversation state to clean up."""

    def _build_reply_headers(
        self,
        parsed: EmailParsedMessage,
        conversation_id: str | None,
    ) -> tuple[str, list[str]]:
        """Build subject and references for an email reply.

        Args:
            parsed: Email parsed message with threading state.
            conversation_id: Conversation ID, or None if the message did
                not get as far as having one.

        Returns:
            Tuple of (subject, references_list).
        """
        if conversation_id is None:
            message_id = parsed.original_message_id
            return (
                f"Re: {parsed.decoded_subject}",
                [message_id] if message_id else [],
            )

        # Strip existing "Re: " prefixes to avoid accumulation
        clean_subject = parsed.decoded_subject
        while clean_subject.lower().startswith("re: "):
            clean_subject = clean_subject[4:]

        # Build subject with conversation ID
        if f"[ID:{conversation_id}]" not in clean_subject:
            subject = f"Re: [ID:{conversation_id}] {clean_subject}"
        else:
            subject = f"Re: {clean_subject}"

        # Build references list
        references = parsed.original_references
        message_id = parsed.original_message_id
        references_list = (
            references + [message_id]
            if references and message_id
            else [message_id]
            if message_id
            else []
        )

        return subject, references_list
