# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Delivery routing for scheduled task results.

Dispatches delivery to the appropriate channel adapter based on the
schedule's ``deliver.channel`` setting.  Currently only email delivery
is supported.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from airut._json_types import JsonDict
from airut.conversation import list_outbox_files
from airut.gateway.config import ScheduleConfig
from airut.gateway.email.adapter import (
    EmailChannelAdapter,
    EmailParsedMessage,
)
from airut.gateway.service.message_processing import SandboxTaskResult
from airut.gateway.service.outbox import finish_delivery


if TYPE_CHECKING:
    from airut.gateway.service.repo_handler import RepoHandler

logger = logging.getLogger(__name__)


def deliver_result(
    repo_handler: RepoHandler,
    schedule_name: str,
    config: ScheduleConfig,
    result: SandboxTaskResult,
) -> bool:
    """Deliver a scheduled task result via the configured channel.

    Looks up the adapter from ``repo_handler.adapters`` at delivery
    time (not cached), so adapter recreation during config reload does
    not invalidate the scheduler's state.

    Args:
        repo_handler: Repo handler with channel adapters.
        schedule_name: Name of the schedule.
        config: Schedule configuration.
        result: Sandbox execution result.

    Returns:
        Whether the result was delivered.  Failures are logged.
    """
    channel_type = config.deliver.channel
    adapter = repo_handler.adapters.get(channel_type)

    if adapter is None:
        logger.error(
            "Schedule '%s/%s': delivery channel '%s' not found",
            repo_handler.config.repo_id,
            schedule_name,
            channel_type,
        )
        return False

    if isinstance(adapter, EmailChannelAdapter):
        return _deliver_via_email(adapter, schedule_name, config, result)
    logger.error(
        "Schedule '%s/%s': unsupported delivery channel type: %s",
        repo_handler.config.repo_id,
        schedule_name,
        type(adapter).__name__,
    )
    return False


def reply_context(
    repo_handler: RepoHandler, schedule_name: str, config: ScheduleConfig
) -> JsonDict | None:
    """Return where to tell a schedule's recipient of an interrupted run.

    Args:
        repo_handler: Repo handler with channel adapters.
        schedule_name: Name of the schedule.
        config: Schedule configuration.

    Returns:
        A reply context for the delivery channel's adapter, or None if
        results cannot be delivered either.
    """
    adapter = repo_handler.adapters.get(config.deliver.channel)
    if not isinstance(adapter, EmailChannelAdapter):
        return None
    return adapter.dump_reply_context(
        EmailParsedMessage(
            sender=config.deliver.to,
            body="",
            conversation_id=None,
            model_hint=None,
            decoded_subject=config.subject or schedule_name,
        )
    )


def _deliver_via_email(
    adapter: EmailChannelAdapter,
    schedule_name: str,
    config: ScheduleConfig,
    result: SandboxTaskResult,
) -> bool:
    """Deliver result via email adapter's ``send_new_message()``.

    Returns:
        Whether the email was sent.
    """
    display_name = config.subject or schedule_name
    subject = f"[ID:{result.conversation_id}] {display_name}"

    footer = ""
    if result.usage_stats and result.usage_stats.has_any():
        footer = result.usage_stats.format_summary()

    try:
        undelivered = adapter.send_new_message(
            to=config.deliver.to,
            subject=subject,
            body=result.response_text,
            conversation_id=result.conversation_id,
            outbox_files=list_outbox_files(result.layout.outbox),
            footer=footer,
        )
        # The conversation outlives the schedule run — recipients can
        # reply to continue it — so delivered files must not stay behind
        # to be attached again to every later reply.
        finish_delivery(result.layout, result.conversation_id, undelivered)
        logger.info(
            "Schedule '%s': delivered result to %s via email",
            schedule_name,
            config.deliver.to,
        )
        return True
    except Exception:
        logger.exception(
            "Schedule '%s': failed to deliver result to %s",
            schedule_name,
            config.deliver.to,
        )
        return False
