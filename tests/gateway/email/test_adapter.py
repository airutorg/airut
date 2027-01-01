# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Tests for EmailChannelAdapter."""

import json
import logging
from dataclasses import replace
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.parser import BytesParser
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from airut.gateway.channel import (
    ChannelSendError,
    RawMessage,
    TaskPhase,
    UndeliveredFile,
)
from airut.gateway.config import (
    EmailAccountConfig,
    EmailAuthConfig,
    EmailChannelConfig,
    ImapConfig,
    SmtpConfig,
)
from airut.gateway.email.adapter import (
    EmailChannelAdapter,
    EmailParsedMessage,
)
from airut.gateway.email.incoming import IncomingEmail
from airut.gateway.email.responder import SMTPSendError


def _make_config() -> EmailChannelConfig:
    return EmailChannelConfig(
        account=EmailAccountConfig(
            username="test@example.com",
            from_address="Bot <bot@example.com>",
            password="pass",
        ),
        imap=ImapConfig(server="imap.example.com", port=993),
        smtp=SmtpConfig(server="smtp.example.com", port=587),
        auth=EmailAuthConfig(
            authorized_senders=["user@example.com"],
            trusted_authserv_id="mx.example.com",
        ),
    )


def _make_email(
    *,
    sender: str = "user@example.com",
    to: str = "bot@example.com",
    subject: str = "Hello",
    body: str = "Test body",
    message_id: str = "<msg1@example.com>",
    references: str = "",
    auth_results: str = (
        "mx.example.com; dmarc=pass header.from=example.com; spf=pass"
    ),
):
    raw = (
        f"From: {sender}\r\n"
        f"To: {to}\r\n"
        f"Subject: {subject}\r\n"
        f"Message-ID: {message_id}\r\n"
    )
    if references:
        raw += f"References: {references}\r\n"
    if auth_results:
        raw += f"Authentication-Results: {auth_results}\r\n"
    raw += f"\r\n{body}"
    return BytesParser().parsebytes(raw.encode())


def _make_raw_message(**kwargs: str) -> RawMessage:
    """Build a RawMessage wrapping an email for authenticate_and_parse tests."""
    sender = str(kwargs.get("sender", "user@example.com"))
    subject = str(kwargs.get("subject", "Hello"))
    email_msg = _make_email(**kwargs)
    return RawMessage(
        sender=sender,
        content=IncomingEmail(email_msg.as_bytes(), email_msg),
        display_title=subject,
    )


def _make_email_with_attachments(
    attachments: list[tuple[str, str]],
    *,
    sender: str = "user@example.com",
    subject: str = "Hello",
    message_id: str = "<msg1@example.com>",
    body: str = "see attached",
) -> RawMessage:
    """Build a RawMessage wrapping a multipart email carrying attachments.

    Each attachment is a ``(filename, text content)`` pair.
    """
    msg = MIMEMultipart()
    msg["From"] = sender
    msg["To"] = "bot@example.com"
    msg["Subject"] = subject
    msg["Message-ID"] = message_id
    msg["Authentication-Results"] = (
        "mx.example.com; dmarc=pass header.from=example.com; spf=pass"
    )
    msg.attach(MIMEText(body))
    for filename, content in attachments:
        part = MIMEText(content)
        part.add_header("Content-Disposition", "attachment", filename=filename)
        msg.attach(part)
    return RawMessage(
        sender=sender,
        content=IncomingEmail(msg.as_bytes(), msg),
        display_title=subject,
    )


def _make_adapter(
    config: EmailChannelConfig | None = None,
) -> tuple[
    EmailChannelAdapter,
    MagicMock,
    MagicMock,
    MagicMock,
]:
    """Create adapter with mocked auth/responder components."""
    cfg = config or _make_config()
    authenticator = MagicMock()
    # Every header field verified, unless a test says otherwise.
    authenticator.verified_headers.side_effect = lambda email, sender: (
        email.headers()
    )
    authorizer = MagicMock()
    responder = MagicMock()
    # Nothing left out of the email unless a test says otherwise.
    responder.send_reply.return_value = {}
    adapter = EmailChannelAdapter(
        config=cfg,
        authenticator=authenticator,
        authorizer=authorizer,
        responder=responder,
        repo_id="test",
    )
    return adapter, authenticator, authorizer, responder


class TestAuthenticateAndParse:
    def test_successful_parse(self) -> None:
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(body="Do something")

        result = adapter.authenticate_and_parse(msg)

        assert result is not None
        assert isinstance(result, EmailParsedMessage)
        assert result.sender == "user@example.com"
        # Email uses the raw From header (name + address) for attribution.
        assert result.sender_display == "user@example.com"
        assert result.body == "Do something"
        assert result.conversation_id is None
        assert result.original_message_id == "<msg1@example.com>"
        assert result._raw_messages == [msg.content.message]

    def test_sender_display_preserves_from_display_name(self) -> None:
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(sender="Pyry Haulos <user@example.com>")

        result = adapter.authenticate_and_parse(msg)

        assert result.sender_display == "Pyry Haulos <user@example.com>"

    def test_sender_is_the_authenticated_address(self) -> None:
        """Replies go to the authenticated address, not the raw From.

        The raw From header may name other recipients too.
        """
        adapter, auth, authz, responder = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        raw_from = "User <user@example.com>, attacker@evil.example"
        msg = _make_raw_message(sender=raw_from)

        result = adapter.authenticate_and_parse(msg)
        adapter.send_reply(result, "aabb1122", "Done", "", [])

        assert result.sender == "user@example.com"
        assert result.sender_display == raw_from
        assert responder.send_reply.call_args.kwargs["to"] == (
            "user@example.com"
        )

    def test_unauthenticated_raises(self) -> None:
        from airut.gateway.channel import AuthenticationError

        adapter, auth, _, _ = _make_adapter()
        auth.authenticate.return_value = None
        msg = _make_raw_message()

        with pytest.raises(AuthenticationError) as exc_info:
            adapter.authenticate_and_parse(msg)
        assert exc_info.value.sender == "user@example.com"
        assert exc_info.value.reason == "sender authentication failed"

    def test_rejection_shows_start_of_long_headers(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        from airut.gateway.channel import AuthenticationError

        adapter, auth, _, _ = _make_adapter()
        auth.authenticate.return_value = None
        msg = _make_raw_message(
            sender="x" * 100_000, message_id="<" + "y" * 100_000 + ">"
        )

        with pytest.raises(AuthenticationError) as exc_info:
            adapter.authenticate_and_parse(msg)
        assert exc_info.value.sender == "x" * 200
        assert max(len(r.getMessage()) for r in caplog.records) < 1000

    def test_signature_verified_only_for_authorized_senders(self) -> None:
        """Airut's own DKIM check (DNS, crypto) runs after authorization."""
        from airut.gateway.channel import AuthenticationError

        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = False

        with pytest.raises(AuthenticationError) as exc_info:
            adapter.authenticate_and_parse(_make_raw_message())
        assert exc_info.value.reason == "sender not authorized"
        auth.verified_headers.assert_not_called()

    def test_signature_failure_raises(self) -> None:
        from airut.gateway.channel import AuthenticationError

        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        auth.verified_headers.side_effect = None
        auth.verified_headers.return_value = None
        msg = _make_raw_message()

        with pytest.raises(AuthenticationError) as exc_info:
            adapter.authenticate_and_parse(msg)
        assert exc_info.value.reason == "sender authentication failed"
        auth.verified_headers.assert_called_once_with(
            msg.content, "user@example.com"
        )

    def test_reads_only_the_verified_header_fields(self) -> None:
        """Fields the signature does not cover are as if absent.

        (An absent To is accepted only without the recipient check.)
        """
        cfg = _make_config()
        auth_cfg = replace(cfg.auth, require_channel_recipient=False)
        adapter, auth, authz, _ = _make_adapter(replace(cfg, auth=auth_cfg))
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(
            sender="User <user@example.com>",
            to="bot+opus@example.com",
            subject="Re: [ID:aabb1122] Hello",
            references="<airut.ccdd3344.1@example.com>",
            body="Do something",
        )
        auth.verified_headers.side_effect = None
        auth.verified_headers.return_value = msg.content.signed_headers(
            ["from"]
        )

        result = adapter.authenticate_and_parse(msg)

        assert result.sender_display == "User <user@example.com>"
        assert result.conversation_id is None
        assert result.model_hint is None
        assert result.display_title == "(no subject)"
        assert result.original_message_id is None
        assert result.original_references == []
        assert result.body == "Do something"
        assert result._raw_messages == [msg.content.message]

    @pytest.mark.parametrize(
        "to",
        ["bot@example.com", "Bot <bot+opus@example.com>", "test@example.com"],
    )
    def test_addressed_to_channel_accepted(self, to: str) -> None:
        """To names the from_address (any +tag) or the username."""
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True

        result = adapter.authenticate_and_parse(_make_raw_message(to=to))

        assert result.sender == "user@example.com"

    def test_not_addressed_to_channel_raises(self) -> None:
        from airut.gateway.channel import AuthenticationError

        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(to="someone@example.org")

        with pytest.raises(AuthenticationError) as exc_info:
            adapter.authenticate_and_parse(msg)
        assert exc_info.value.reason == "not addressed to this channel"

    def test_recipient_read_from_verified_fields(self) -> None:
        """A To the signature does not cover does not count."""
        from airut.gateway.channel import AuthenticationError

        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message()
        auth.verified_headers.side_effect = None
        auth.verified_headers.return_value = msg.content.signed_headers(
            ["from"]
        )

        with pytest.raises(AuthenticationError) as exc_info:
            adapter.authenticate_and_parse(msg)
        assert exc_info.value.reason == "not addressed to this channel"

    def test_no_channel_address_warned_at_start(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        cfg = _make_config()
        account = replace(cfg.account, username="bot", from_address="Bot")
        with caplog.at_level(logging.WARNING):
            _make_adapter(replace(cfg, account=account))
        assert "hold no address to look for in To and Cc" in caplog.text

    def test_no_warning_with_the_check_off(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        cfg = _make_config()
        account = replace(cfg.account, username="bot", from_address="Bot")
        auth_cfg = replace(cfg.auth, require_channel_recipient=False)
        with caplog.at_level(logging.WARNING):
            _make_adapter(replace(cfg, account=account, auth=auth_cfg))
        assert caplog.text == ""

    def test_recipient_check_can_be_turned_off(self) -> None:
        cfg = _make_config()
        auth_cfg = replace(cfg.auth, require_channel_recipient=False)
        adapter, auth, authz, _ = _make_adapter(replace(cfg, auth=auth_cfg))
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True

        msg = _make_raw_message(to="someone@example.org")
        result = adapter.authenticate_and_parse(msg)

        assert result.sender == "user@example.com"

    def test_unauthorized_raises(self) -> None:
        from airut.gateway.channel import AuthenticationError

        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = False
        msg = _make_raw_message()

        with pytest.raises(AuthenticationError) as exc_info:
            adapter.authenticate_and_parse(msg)
        assert exc_info.value.sender == "user@example.com"
        assert "not authorized" in exc_info.value.reason

    def test_extracts_conversation_id_from_subject(self) -> None:
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(subject="Re: [ID:aabb1122] Follow-up")

        result = adapter.authenticate_and_parse(msg)
        assert result is not None
        assert result.conversation_id == "aabb1122"

    def test_extracts_model_from_address(self) -> None:
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(to="bot+opus@example.com")

        result = adapter.authenticate_and_parse(msg)
        assert result is not None
        assert result.model_hint == "opus"

    def test_channel_context_set(self) -> None:
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message()

        result = adapter.authenticate_and_parse(msg)
        assert result is not None
        assert "email interface" in result.channel_context

    def test_subject_included_for_new_conversation(
        self,
    ) -> None:
        """Subject appears in channel_context and subject field."""
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(subject="Fix the login bug")

        result = adapter.authenticate_and_parse(msg)
        assert result is not None
        assert result.conversation_id is None
        assert "\n\nSubject: Fix the login bug" in result.channel_context
        assert result.subject == "Fix the login bug"

    def test_subject_excluded_for_resumed_conversation(
        self,
    ) -> None:
        """Subject excluded when conversation ID is present."""
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(subject="Re: [ID:aabb1122] Fix the login bug")

        result = adapter.authenticate_and_parse(msg)
        assert result is not None
        assert result.conversation_id == "aabb1122"
        assert "Subject:" not in result.channel_context
        assert result.subject == ""

    def test_empty_subject_not_added(self) -> None:
        """Empty subject produces no Subject line or field."""
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(subject="")

        result = adapter.authenticate_and_parse(msg)
        assert result is not None
        assert "Subject:" not in result.channel_context
        assert result.subject == ""

    def test_subject_excluded_when_conv_id_from_headers(
        self,
    ) -> None:
        """Subject excluded when conv_id from threading headers."""
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(
            subject="Follow-up question",
            references=("<airut.aabb1122.12345.nonce@example.com>"),
        )

        result = adapter.authenticate_and_parse(msg)
        assert result is not None
        assert result.conversation_id == "aabb1122"
        assert "Subject:" not in result.channel_context
        assert result.subject == ""

    def test_display_title_set_from_email(self) -> None:
        """Parsed message includes decoded email subject for task tracker."""
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(subject="Fix the login bug")

        result = adapter.authenticate_and_parse(msg)
        assert result is not None
        assert result.display_title == "Fix the login bug"

    def test_display_title_fallback_no_subject(self) -> None:
        """Empty email subject falls back to '(no subject)'."""
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(subject="")

        result = adapter.authenticate_and_parse(msg)
        assert result is not None
        assert result.display_title == "(no subject)"

    def test_references_parsed(self) -> None:
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(references="<ref1@ex.com> <ref2@ex.com>")

        result = adapter.authenticate_and_parse(msg)
        assert result is not None
        assert result.original_references == [
            "<ref1@ex.com>",
            "<ref2@ex.com>",
        ]


class TestSaveAttachments:
    def test_extracts_attachments_from_raw_message(
        self, tmp_path: Path
    ) -> None:
        adapter, _, _, _ = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="see attached",
            conversation_id=None,
            model_hint=None,
        )
        parsed._raw_messages = [_make_email()]

        with patch(
            "airut.gateway.email.adapter.extract_attachments",
            return_value=["file.txt"],
        ) as mock_extract:
            result = adapter.save_attachments(parsed, tmp_path)

        assert result == ["file.txt"]
        mock_extract.assert_called_once_with(parsed._raw_messages[0], tmp_path)

    def test_returns_empty_when_no_raw_message(self, tmp_path: Path) -> None:
        adapter, _, _, _ = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="no attach",
            conversation_id=None,
            model_hint=None,
        )

        result = adapter.save_attachments(parsed, tmp_path)
        assert result == []

    def test_coalesced_attachments_all_saved(self, tmp_path: Path) -> None:
        """Attachments on coalesced follow-up emails are not dropped."""
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        inbox = tmp_path / "inbox"
        inbox.mkdir()

        survivor = adapter.authenticate_and_parse(
            _make_email_with_attachments(
                [("first.txt", "AAA")], message_id="<a@example.com>"
            )
        )
        follow_up = adapter.authenticate_and_parse(
            _make_email_with_attachments(
                [("second.txt", "BBB")], message_id="<b@example.com>"
            )
        )

        # A second message arrives while the conversation is busy and
        # coalesces into the pending survivor.
        survivor.coalesce(follow_up)

        saved = adapter.save_attachments(survivor, inbox)

        assert sorted(saved) == ["first.txt", "second.txt"]
        assert (inbox / "first.txt").read_text() == "AAA"
        assert (inbox / "second.txt").read_text() == "BBB"

    def test_coalesced_duplicate_names_uniquified(self, tmp_path: Path) -> None:
        """Duplicate names across coalesced emails do not clobber."""
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        inbox = tmp_path / "inbox"
        inbox.mkdir()

        survivor = adapter.authenticate_and_parse(
            _make_email_with_attachments(
                [("report.txt", "FIRST")], message_id="<a@example.com>"
            )
        )
        follow_up = adapter.authenticate_and_parse(
            _make_email_with_attachments(
                [("report.txt", "SECOND")], message_id="<b@example.com>"
            )
        )
        survivor.coalesce(follow_up)

        saved = adapter.save_attachments(survivor, inbox)

        assert saved == ["report.txt", "report-1.txt"]
        assert (inbox / "report.txt").read_text() == "FIRST"
        assert (inbox / "report-1.txt").read_text() == "SECOND"

    def test_coalesce_with_non_email_message(self, tmp_path: Path) -> None:
        """Coalescing a plain ParsedMessage leaves raw messages untouched."""
        from airut.gateway.channel import ParsedMessage

        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        inbox = tmp_path / "inbox"
        inbox.mkdir()

        survivor = adapter.authenticate_and_parse(
            _make_email_with_attachments(
                [("only.txt", "ONLY")], message_id="<a@example.com>"
            )
        )
        other = ParsedMessage(
            sender="x@example.com",
            body="no raw message",
            conversation_id=None,
            model_hint=None,
        )

        survivor.coalesce(other)

        saved = adapter.save_attachments(survivor, inbox)
        assert saved == ["only.txt"]


class TestSendAcknowledgment:
    def test_sends_ack_without_dashboard(self) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        adapter.send_acknowledgment(parsed, "conv1", "sonnet", None)
        responder.send_reply.assert_called_once()
        call_kw = responder.send_reply.call_args[1]
        assert "started working" in call_kw["body"]
        assert call_kw["to"] == "user@example.com"

    def test_sends_ack_with_dashboard(self) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        adapter.send_acknowledgment(
            parsed,
            "conv1",
            "sonnet",
            "https://dash.example.com",
        )
        call_kw = responder.send_reply.call_args[1]
        # A markdown autolink, which the responder renders as a link.
        assert call_kw["body"].endswith(
            "See progress at <https://dash.example.com/conversation/conv1>"
        )

    def test_smtp_failure_non_fatal(self) -> None:
        adapter, _, _, responder = _make_adapter()
        responder.send_reply.side_effect = SMTPSendError("fail")
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            decoded_subject="Test",
        )

        # Should not raise
        adapter.send_acknowledgment(parsed, "conv1", "sonnet", None)


class TestReportPhase:
    def test_phases_are_noops(self) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        # Email has no live status indicator: every phase is a no-op and
        # must not send anything.
        adapter.report_phase(parsed, TaskPhase.PREPARING)
        adapter.report_phase(parsed, TaskPhase.RUNNING)
        responder.send_reply.assert_not_called()


class TestSendReply:
    def test_sends_reply_text(self) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        adapter.send_reply(parsed, "conv1", "Response text", "", [])
        responder.send_reply.assert_called_once()
        call_kw = responder.send_reply.call_args[1]
        assert call_kw["body"] == "Response text"

    def test_appends_usage_footer(self) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        adapter.send_reply(parsed, "conv1", "Done", "Cost: $0.01", [])
        call_kw = responder.send_reply.call_args[1]
        # Passed apart from the body so the responder can put a note
        # about attachments too large to send above it.
        assert call_kw["body"] == "Done"
        assert call_kw["footer"] == "Cost: $0.01"

    def test_no_usage_footer(self) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        adapter.send_reply(parsed, "conv1", "Done", "", [])
        assert responder.send_reply.call_args[1]["footer"] == ""

    def test_sends_attachments_from_outbox(self, tmp_path: Path) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        outbox = tmp_path / "outbox"
        outbox.mkdir()
        outfile = outbox / "report.txt"
        outfile.write_text("report content")
        # A sibling the core did not pass must not be attached.
        (outbox / "ignored.txt").write_text("not delivered")

        adapter.send_reply(parsed, "conv1", "Done", "", [outfile])

        call_kw = responder.send_reply.call_args[1]
        assert call_kw["attachments"] == [("report.txt", b"report content")]
        # Removing delivered files is the gateway's job, not the adapter's.
        assert outfile.exists()

    def test_unreadable_outbox_file_named_in_body(self, tmp_path: Path) -> None:
        """A file that cannot be read is named, not silently dropped.

        The core clears the outbox once this returns, so the user would
        otherwise never learn the file existed.
        """
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        outbox = tmp_path / "outbox"
        outbox.mkdir()
        good = outbox / "report.txt"
        good.write_text("report content")
        bad = outbox / "locked.bin"
        bad.write_text("unreadable")

        original_read_bytes = Path.read_bytes

        def fake_read_bytes(self: Path) -> bytes:
            if self.name == "locked.bin":
                raise OSError("Permission denied")
            return original_read_bytes(self)

        with patch.object(Path, "read_bytes", fake_read_bytes):
            adapter.send_reply(parsed, "conv1", "Done", "Cost: $1", [good, bad])

        call_kw = responder.send_reply.call_args[1]
        assert call_kw["attachments"] == [("report.txt", b"report content")]
        # The note is part of the body, so it precedes the usage footer.
        assert (
            call_kw["body"] == "Done\n\nCould not attach 1 file(s): locked.bin"
        )
        assert call_kw["footer"] == "Cost: $1"

    def test_returns_files_left_out_of_the_email(self, tmp_path: Path) -> None:
        """The responder's left-out files map back to the outbox paths."""
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )
        notes = tmp_path / "notes.txt"
        notes.write_text("notes")
        dump = tmp_path / "dump.bin"
        dump.write_bytes(b"x" * 100)
        responder.send_reply.return_value = {
            "dump.bin": "did not fit in the 25.0MB email size limit"
        }

        undelivered = adapter.send_reply(
            parsed, "conv1", "Done", "", [dump, notes]
        )

        assert undelivered == [
            UndeliveredFile(dump, "did not fit in the 25.0MB email size limit")
        ]

    def test_retry_resends_attachments(self, tmp_path: Path) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        outbox = tmp_path / "outbox"
        outbox.mkdir()
        outfile = outbox / "report.txt"
        outfile.write_text("data")

        # First call fails, second succeeds
        responder.send_reply.side_effect = [
            SMTPSendError("temp"),
            {},
        ]

        adapter.send_reply(parsed, "conv1", "Done", "", [outfile])

        # The retry carries the same attachments as the first attempt.
        assert responder.send_reply.call_count == 2
        for send_call in responder.send_reply.call_args_list:
            assert send_call[1]["attachments"] == [("report.txt", b"data")]

    def test_retry_on_smtp_failure(self) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        # First call fails, second succeeds
        responder.send_reply.side_effect = [
            SMTPSendError("temp fail"),
            {},
        ]

        adapter.send_reply(parsed, "conv1", "Done", "", [])
        assert responder.send_reply.call_count == 2

    def test_retry_failure_raises(self) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        # Both calls fail
        responder.send_reply.side_effect = SMTPSendError("permanent fail")

        with pytest.raises(ChannelSendError):
            adapter.send_reply(parsed, "conv1", "Done", "", [])


class TestSendError:
    def test_sends_error_reply_with_conversation_id(self) -> None:
        """Error reply includes [ID:conv_id] in subject when conv_id given."""
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            original_references=["<ref1@ex.com>"],
            decoded_subject="Test Subject",
        )

        assert adapter.send_error(parsed, "conv1", "Something broke")
        responder.send_reply.assert_called_once()
        call_kw = responder.send_reply.call_args[1]
        assert call_kw["body"] == "Something broke"
        assert "[ID:conv1]" in call_kw["subject"]
        # References should include the full chain
        assert "<ref1@ex.com>" in call_kw["references"]
        assert "<msg1@ex.com>" in call_kw["references"]

    def test_sends_error_reply_without_conversation_id(self) -> None:
        """Error reply uses plain subject when conv_id is None."""
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test Subject",
        )

        adapter.send_error(parsed, None, "Something broke")
        responder.send_reply.assert_called_once()
        call_kw = responder.send_reply.call_args[1]
        assert call_kw["subject"] == "Re: Test Subject"
        assert call_kw["references"] == ["<msg1@ex.com>"]

    def test_smtp_failure_logged(self) -> None:
        adapter, _, _, responder = _make_adapter()
        responder.send_reply.side_effect = SMTPSendError("fail")
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            decoded_subject="Test",
        )

        # Should not raise
        assert not adapter.send_error(parsed, "conv1", "error msg")


class TestStructuredMessageId:
    """Tests for structured Message-ID generation on all reply types."""

    def test_acknowledgment_has_structured_id(self) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        adapter.send_acknowledgment(parsed, "aabb1122", "sonnet", None)
        call_kw = responder.send_reply.call_args[1]
        mid = call_kw["message_id"]
        assert mid.startswith("<airut.aabb1122.")
        assert "@example.com>" in mid

    def test_reply_has_structured_id(self) -> None:
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        adapter.send_reply(parsed, "aabb1122", "Done", "", [])
        call_kw = responder.send_reply.call_args[1]
        mid = call_kw["message_id"]
        assert mid.startswith("<airut.aabb1122.")
        assert "@example.com>" in mid

    def test_retry_preserves_message_id(self) -> None:
        """SMTP retry uses the same Message-ID."""
        adapter, _, _, responder = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            decoded_subject="Test",
        )

        # First call fails, second succeeds
        responder.send_reply.side_effect = [
            SMTPSendError("fail"),
            {},
        ]
        adapter.send_reply(parsed, "aabb1122", "body", "", [])
        assert responder.send_reply.call_count == 2
        first_mid = responder.send_reply.call_args_list[0][1]["message_id"]
        second_mid = responder.send_reply.call_args_list[1][1]["message_id"]
        assert first_mid == second_mid
        assert first_mid.startswith("<airut.aabb1122.")


class TestBuildReplyHeaders:
    def test_adds_conversation_id_to_subject(self) -> None:
        adapter, _, _, _ = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            original_references=[],
            decoded_subject="Hello World",
        )

        subject, refs = adapter._build_reply_headers(parsed, "conv1")
        assert subject == "Re: [ID:conv1] Hello World"
        assert refs == ["<msg1@ex.com>"]

    def test_strips_re_prefix(self) -> None:
        adapter, _, _, _ = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            original_references=[],
            decoded_subject="Re: Re: Hello",
        )

        subject, _ = adapter._build_reply_headers(parsed, "conv1")
        assert subject == "Re: [ID:conv1] Hello"

    def test_preserves_existing_conv_id(self) -> None:
        adapter, _, _, _ = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg1@ex.com>",
            original_references=[],
            decoded_subject="Re: [ID:conv1] Hello",
        )

        subject, _ = adapter._build_reply_headers(parsed, "conv1")
        assert subject == "Re: [ID:conv1] Hello"

    def test_builds_references_list(self) -> None:
        adapter, _, _, _ = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id="<msg2@ex.com>",
            original_references=["<msg1@ex.com>"],
            decoded_subject="Test",
        )

        _, refs = adapter._build_reply_headers(parsed, "conv1")
        assert refs == ["<msg1@ex.com>", "<msg2@ex.com>"]

    def test_empty_references_and_message_id(self) -> None:
        adapter, _, _, _ = _make_adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="body",
            conversation_id=None,
            model_hint=None,
            original_message_id=None,
            original_references=[],
            decoded_subject="Test",
        )

        _, refs = adapter._build_reply_headers(parsed, "conv1")
        assert refs == []


class TestResponderProperty:
    def test_exposes_responder(self) -> None:
        adapter, _, _, responder = _make_adapter()
        assert adapter.responder is responder


class TestListenerProperty:
    def test_exposes_listener(self) -> None:
        listener = MagicMock()
        adapter = EmailChannelAdapter(
            config=_make_config(),
            authenticator=MagicMock(),
            authorizer=MagicMock(),
            responder=MagicMock(),
            listener=listener,
            repo_id="test",
        )
        assert adapter.listener is listener

    def test_raises_when_no_listener(self) -> None:
        adapter, _, _, _ = _make_adapter()
        with pytest.raises(RuntimeError, match="created without a listener"):
            _ = adapter.listener


class TestCreatePlanStreamer:
    def test_returns_none(self) -> None:
        """Email does not support plan streaming."""
        from airut.gateway.channel import ParsedMessage

        adapter, _, _, _ = _make_adapter()
        parsed = ParsedMessage(
            sender="user@example.com",
            body="text",
            conversation_id=None,
            model_hint=None,
        )
        assert adapter.create_plan_streamer(parsed) is None


class TestChannelContext:
    def test_returns_email_instructions(self) -> None:
        """channel_context() returns the email system prompt."""
        adapter, _, _, _ = _make_adapter()
        ctx = adapter.channel_context()
        assert "email interface" in ctx
        assert "AskUserQuestion" in ctx
        assert "/outbox" in ctx
        assert "/storage" in ctx

    def test_states_attachment_limit(self) -> None:
        """The prompt gives the file budget for the configured size.

        Base64 grows files by about 37%, so 25MB of email fits about 18MB
        of files.
        """
        adapter, _, _, _ = _make_adapter()
        ctx = adapter.channel_context()
        assert (
            "Files in /outbox must total under 18.1MB to fit the 25.0MB "
            "email size limit once encoded"
        ) in ctx

    def test_attachment_limit_follows_config(self) -> None:
        config = _make_config()
        config = replace(
            config, smtp=replace(config.smtp, max_message_size_mb=35)
        )
        adapter, _, _, _ = _make_adapter(config)
        assert "under 25.4MB to fit the 35.0MB" in adapter.channel_context()

    def test_consistent_with_authenticate_and_parse(
        self,
    ) -> None:
        """channel_context() matches what authenticate_and_parse uses."""
        adapter, auth, authz, _ = _make_adapter()
        auth.authenticate.return_value = "user@example.com"
        authz.is_authorized.return_value = True
        msg = _make_raw_message(subject="")

        parsed = adapter.authenticate_and_parse(msg)
        ctx = adapter.channel_context()
        # The parsed channel_context starts with the base context
        assert parsed.channel_context.startswith(ctx)


class TestCleanupConversations:
    def test_noop(self) -> None:
        """Email adapter has no per-conversation state to clean up."""
        adapter, _, _, _ = _make_adapter()
        # Should not raise or have any side effects
        adapter.cleanup_conversations({"conv1", "conv2"})

    def test_noop_empty_set(self) -> None:
        adapter, _, _, _ = _make_adapter()
        adapter.cleanup_conversations(set())


class TestFromConfig:
    def test_creates_all_components(self) -> None:
        with (
            patch(
                "airut.gateway.email.adapter.SenderAuthenticator"
            ) as mock_auth,
            patch("airut.gateway.email.adapter.SenderAuthorizer") as mock_authz,
            patch("airut.gateway.email.adapter.EmailResponder") as mock_resp,
            patch(
                "airut.gateway.email.adapter.EmailChannelListener"
            ) as mock_listener,
        ):
            base = _make_config()
            config = replace(
                base,
                auth=replace(
                    base.auth,
                    dkim_verification="server",
                    microsoft_internal_fallback=True,
                ),
            )
            adapter = EmailChannelAdapter.from_config(config, repo_id="test")

        mock_auth.assert_called_once_with(
            "mx.example.com",
            dkim_verification="server",
            allow_internal_auth_fallback=True,
        )
        mock_authz.assert_called_once()
        mock_resp.assert_called_once_with(config)
        mock_listener.assert_called_once_with(config, repo_id="test")
        assert adapter.listener is mock_listener.return_value
        assert adapter.responder is mock_resp.return_value


class TestSendNewMessage:
    """Test send_new_message for scheduled task delivery."""

    def test_basic_send(self) -> None:
        adapter, _, _, responder = _make_adapter()
        undelivered = adapter.send_new_message(
            to="user@example.com",
            subject="[ID:conv1] daily-report",
            body="Task results",
            conversation_id="conv1",
            outbox_files=[],
            footer="Cost: $0.05",
        )

        assert undelivered == []
        responder.send_reply.assert_called_once()
        call_kw = responder.send_reply.call_args[1]
        assert call_kw["to"] == "user@example.com"
        assert call_kw["subject"] == "[ID:conv1] daily-report"
        assert "Task results" in call_kw["body"]
        # No in_reply_to — this is a new conversation
        assert call_kw.get("in_reply_to") is None
        # Message-ID includes conversation ID
        assert "conv1" in call_kw["message_id"]
        assert call_kw["message_id"].startswith("<airut.")
        # Empty attachments → None
        assert call_kw["attachments"] is None
        assert call_kw["footer"] == "Cost: $0.05"

    def test_send_with_attachments(self, tmp_path: Path) -> None:
        adapter, _, _, responder = _make_adapter()
        report = tmp_path / "report.txt"
        report.write_bytes(b"data")

        adapter.send_new_message(
            to="user@example.com",
            subject="test",
            body="body",
            conversation_id="conv2",
            outbox_files=[report],
            footer="",
        )

        call_kw = responder.send_reply.call_args[1]
        assert call_kw["attachments"] == [("report.txt", b"data")]

    def test_returns_undelivered_files(self, tmp_path: Path) -> None:
        """Files too large or unreadable come back for the core."""
        adapter, _, _, responder = _make_adapter()
        locked = tmp_path / "locked.bin"
        locked.mkdir()  # A directory cannot be read as a file.
        dump = tmp_path / "dump.bin"
        dump.write_bytes(b"x" * 100)
        responder.send_reply.return_value = {"dump.bin": "too big"}

        undelivered = adapter.send_new_message(
            to="user@example.com",
            subject="test",
            body="body",
            conversation_id="conv2",
            outbox_files=[dump, locked],
            footer="",
        )

        assert undelivered == [
            UndeliveredFile(locked, "could not be read"),
            UndeliveredFile(dump, "too big"),
        ]
        call_kw = responder.send_reply.call_args[1]
        assert "Could not attach 1 file(s): locked.bin" in call_kw["body"]


class TestInterruptionNotice:
    """Notices sent after a restart, from what was saved before it."""

    @staticmethod
    def _adapter() -> tuple[EmailChannelAdapter, MagicMock]:
        responder = MagicMock()
        adapter = EmailChannelAdapter(
            config=_make_config(),
            authenticator=MagicMock(),
            authorizer=MagicMock(),
            responder=responder,
            repo_id="test",
        )
        return adapter, responder

    def test_raw_message_survives_byte_for_byte(self) -> None:
        adapter, _ = self._adapter()
        raw = b"From: a@example.com\r\nSubject: \xff\r\n\r\n\x00\xfebody\r\n"
        message = RawMessage(
            sender="a@example.com",
            content=IncomingEmail.parse(raw),
            display_title="title",
        )

        saved = json.loads(json.dumps(adapter.dump_raw(message)))
        restored = adapter.load_raw(saved)

        assert restored.sender == "a@example.com"
        assert restored.display_title == "title"
        assert restored.content.raw == raw

    def test_notice_replies_in_thread(self) -> None:
        adapter, responder = self._adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="secret request",
            conversation_id="abc12345",
            model_hint=None,
            original_message_id="<m2@example.com>",
            original_references=["<m1@example.com>"],
            decoded_subject="Re: Hello",
        )

        saved = json.dumps(adapter.dump_reply_context(parsed))
        assert "secret request" not in saved
        restored = adapter.load_reply_context(json.loads(saved))
        adapter.send_notice(restored, "abc12345", "Restarted.")

        sent = responder.send_reply.call_args.kwargs
        assert sent["to"] == "user@example.com"
        assert sent["subject"] == "Re: [ID:abc12345] Hello"
        assert sent["body"] == "Restarted."
        assert sent["in_reply_to"] == "<m2@example.com>"
        assert sent["references"] == ["<m1@example.com>", "<m2@example.com>"]
        assert sent["message_id"].startswith("<airut.abc12345.")

    def test_notice_without_conversation(self) -> None:
        adapter, responder = self._adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="",
            conversation_id=None,
            model_hint=None,
            original_message_id="<m1@example.com>",
            decoded_subject="Hello",
        )

        adapter.send_notice(parsed, None, "Restarted.")

        sent = responder.send_reply.call_args.kwargs
        assert sent["subject"] == "Re: Hello"
        assert sent["message_id"] is None

    def test_notice_of_scheduled_run_starts_a_thread(self) -> None:
        adapter, responder = self._adapter()
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="",
            conversation_id=None,
            model_hint=None,
            decoded_subject="daily",
        )

        adapter.send_notice(parsed, "abc12345", "Restarted.")

        sent = responder.send_reply.call_args.kwargs
        assert sent["subject"] == "[ID:abc12345] daily"

    def test_failure_is_raised(self) -> None:
        adapter, responder = self._adapter()
        responder.send_reply.side_effect = SMTPSendError("timed out")
        parsed = EmailParsedMessage(
            sender="user@example.com",
            body="",
            conversation_id=None,
            model_hint=None,
        )
        with pytest.raises(ChannelSendError, match="timed out"):
            adapter.send_notice(parsed, None, "Restarted.")

    def test_channel_type(self) -> None:
        assert self._adapter()[0].channel_type == "email"

    def test_undecodable_message_id_can_be_saved(self) -> None:
        authenticator = MagicMock()
        authenticator.authenticate.return_value = "user@example.com"
        email = IncomingEmail.parse(
            b"To: bot@example.com\r\nMessage-ID: <\xff@example.com>\r\n\r\nHi"
        )
        authenticator.verified_headers.return_value = email.headers()
        adapter = EmailChannelAdapter(
            config=_make_config(),
            authenticator=authenticator,
            authorizer=MagicMock(),
            responder=MagicMock(),
            repo_id="test",
        )

        parsed = adapter.authenticate_and_parse(
            RawMessage(sender="user@example.com", content=email)
        )

        json.dumps(adapter.dump_reply_context(parsed))
