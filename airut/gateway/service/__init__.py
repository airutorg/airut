# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Gateway service package.

Provides the main gateway service that monitors messaging channels, executes
Claude Code in containers, and replies with results.

The service has been modularized into the following components:
- gateway: Main GatewayService orchestrator and entry point
- adapter_factory: Channel adapter creation from config
- repo_handler: Per-repository handler (listener, auth, conversation mgmt)
- message_processing: Message processing and Claude execution
- task_journal: On-disk record of unfinished tasks
- interruption: Notices about tasks a restart interrupted
- usage_stats: Usage statistics extraction from Claude output
- worker_pool: Shared worker pool for message processing and scheduled runs
"""

from airut.gateway.service.gateway import (
    GatewayService,
    capture_version_info,
    main,
)
from airut.gateway.service.message_processing import (
    SandboxTaskResult,
    build_recovery_prompt,
    process_message,
    run_in_sandbox,
)
from airut.gateway.service.repo_handler import RepoHandler
from airut.gateway.service.usage_stats import UsageStats


__all__ = [
    # gateway
    "GatewayService",
    "capture_version_info",
    "main",
    # repo_handler
    "RepoHandler",
    # message_processing
    "SandboxTaskResult",
    "build_recovery_prompt",
    "process_message",
    "run_in_sandbox",
    # usage_stats
    "UsageStats",
]
