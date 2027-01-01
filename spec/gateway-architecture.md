# Gateway

Protocol-agnostic gateway for interacting with codebases via Claude Code.
Enables authorized users to send instructions via messaging channels (email,
Slack, etc.) and receive Claude's responses with full conversation state
management.

## Overview

A persistent Python daemon that monitors messaging channels, spins up ephemeral
Claude Code sessions in containers, and replies with results. Each conversation
maps to an isolated git checkout with persistent `.claude/` session state.

**Key principle**: Messaging channels as stateful interfaces to Claude Code,
with git-based conversation isolation and container-based execution for
security.

## Architecture

### Channel Abstraction

The gateway separates protocol-agnostic orchestration (conversation management,
sandbox execution, session resumption, dashboard tracking) from channel-specific
protocol handling (email IMAP/SMTP, Slack Socket Mode, etc.) via types in
`gateway/channel.py`:

- **`ParsedMessage`** — Protocol-agnostic dataclass produced by the channel
  adapter after authentication and parsing. Contains sender, sender_display,
  received_at, body, conversation_id, model_hint, attachments, display_title,
  channel_context, and subject. `sender` is the canonical trust anchor (email
  address / Slack user ID); `sender_display` is the human-readable attribution
  string (email `From` header / resolved Slack `DisplayName <U123>`), exposed
  via the `display_sender` property which falls back to `sender`. `received_at`
  is the gateway-stamped receipt time used for the prompt header timestamp. The
  `subject` field carries the email subject line (or equivalent) for new
  conversations; it is included in `channel_context` so Claude sees it in the
  prompt. When a new-conversation email has a subject but an empty body, the
  subject alone drives the task — the empty body is allowed.
- **`AuthenticationError`** — Exception raised by `authenticate_and_parse()`
  when authentication or authorization fails. Carries `sender` (raw sender
  identity for dashboard visibility) and `reason` (human-readable rejection
  reason). Allows the gateway core to update the task tracker without
  protocol-specific knowledge.
- **`ChannelListener`** — `typing.Protocol` defining the listener lifecycle
  interface. Non-blocking `start(submit)` spawns internal threads; blocking
  `stop()` ensures clean shutdown, and must be safe on a listener that was never
  started (or failed to start) and when repeated; `status` property exposes
  health without callbacks. Each implementation manages its own threads,
  reconnection logic, and health tracking.
- **`ChannelHealth`** — Enum with states `STARTING`, `CONNECTED`, `DEGRADED`
  (not connected, internally retrying), and `FAILED` (hard failure: the listener
  has stopped and cannot recover without a restart). Listeners never give up on
  a lost connection — a temporary outage must not become a permanent one — so
  `FAILED` is not used for connection loss. Reflected in the repo status, see
  [Channel Health](#channel-health).
- **`ChannelStatus`** — Frozen dataclass with `health`, `message`, and
  `error_type` for structured health reporting.
- **`RawMessage[T]`** — Generic dataclass wrapping a channel-specific payload
  (`T`) with sender identity and display_title. The email channel uses
  `RawMessage[IncomingEmail]` (the message's bytes as fetched, which DKIM
  verification needs, and the parsed message); the Slack channel uses
  `RawMessage[dict[str, Any]]`; the core uses `RawMessage[Any]`.
- **`ChannelConfig`** — `typing.Protocol` defining the configuration interface
  for channel implementations. Requires `channel_type` (e.g., `"email"`),
  `channel_info` (human-readable summary for dashboard display), and
  `channel_detail` (additional detail such as agent email address) properties.
  All channel config dataclasses (e.g., `EmailChannelConfig`) implement this
  protocol.
- **`ChannelAdapter`** — `typing.Protocol` defining the interface between the
  core and channel implementations: `listener` property (a `ChannelListener`),
  `authenticate_and_parse()`, `save_attachments()`, `send_acknowledgment()`,
  `send_reply()`, `send_error()`, `cleanup_conversations()`, and, for
  [interrupted tasks](#interrupted-tasks), `send_notice()` with the `dump_*()`
  and `load_*()` methods that carry messages across a restart.

Each channel implements `ChannelAdapter` (e.g., `EmailChannelAdapter` in
`gateway/email/adapter.py`, `SlackChannelAdapter` in
`gateway/slack/adapter.py`). The core works entirely through `ParsedMessage`,
`ChannelConfig`, `ChannelListener`, and `ChannelAdapter` — it imports nothing
from channel-specific subpackages. A factory function `create_adapters()` in
`gateway/service/adapter_factory.py` dispatches on each channel config type to
create adapters. A single repo can have multiple channels configured
simultaneously (e.g. both email and Slack); each channel runs its own listener
and feeds messages through the same processing pipeline.

**Outbox ownership:** the core lists the regular files in
`conversations/{ID}/outbox/` (sub-directories and symlinks are skipped, see
below) and passes them to `send_reply()`; adapters attach or upload them but
never delete them. Once `send_reply()` returns, the core clears the outbox. The
outbox is mounted for the whole life of a conversation, so files left behind
would be re-sent with every later reply. Scheduled-task delivery follows the
same rule — its conversation outlives the run, since recipients can reply to
continue it.

A delivery that fails entirely raises `ChannelSendError`, which skips the
cleanup and leaves the files for the next attempt. The `TIMEOUT` outcome takes
the `send_error()` path and deliberately leaves the outbox untouched, so partial
output ships with the next reply.

**Undelivered files are set aside.** An adapter may give up on an individual
file without failing the reply — Slack treats a single failed upload as
non-fatal, and email leaves out unreadable files and files too large to send
(see [Response Construction](#response-construction)). It tells the user, and
`send_reply()` returns each such file with a reason. Instead of deleting them
with the rest of the outbox, the core moves them to `storage/undelivered/`
(adding a `-N` counter if anything, a link included, has the name) and records
them in `conversation.json`. The next message in the conversation names them in
the prompt, after the inbox note, so the agent knows the user never got them and
can still reach them — to split, compress, or summarize — without recreating
them. The record is cleared once the agent has run with that prompt (the run
succeeded or timed out), so a run that fails to start or a container that fails
names the files again on the next attempt. Scheduled-task delivery does the
same; the recipient's reply is the next message.

**Symlinks are never delivered.** The gateway reads the outbox on the host,
where a link written inside the container resolves against a different
filesystem: it either dangles or names an unrelated host file. Delivering one
would let a task exfiltrate host state it was never given (for example a link to
the server config), so links are skipped at listing time and unlinked with the
rest of the outbox — the link only, never its target. Setting files aside guards
the other direction: if `storage/undelivered` is itself a link (storage is
writable by the task), nothing is moved, since following it would let a task
place files of its choosing in any host directory the gateway can write to.

**Attachments are never written through a link.** The inbox is writable from the
container too, so a task can leave a link there, dangling or not, under a name a
later attachment may use. Writing through it would create or overwrite a host
file wherever it points. Attachments are therefore created exclusively: anything
already at the path, link or not, counts as a taken name and the attachment gets
a `-N` suffix instead.

### Components

**Protocol-agnostic core** (`gateway/service/`):

- **GatewayService** — Orchestration, lifecycle management
- **WorkerPool** — Shared executor for message processing and scheduled runs:
  submission, live resize on server reload, and the shutdown drain
- **TaskJournal** — On-disk record of unfinished tasks
- **InterruptionNotifier** — Tells users about tasks a restart interrupted (see
  [Interrupted Tasks](#interrupted-tasks))
- **RepoHandler** — Per-repo state: channel adapters dict, conversation manager.
  Delegates listener lifecycle to each adapter's `listener.start()` /
  `listener.stop()`. Has zero channel-specific imports. The `adapters` dict is
  keyed by channel type (e.g.
  `{"email": EmailChannelAdapter, "slack": SlackChannelAdapter}`). Starting is
  all or nothing: if the mirror update or any listener fails to start, every
  listener of the repo is stopped before the error propagates, so a repo that
  failed to start receives no messages.
- **ConversationManager** — Git checkout management and state persistence
- **ChannelHealthMonitor** — Polls listener health into repo status (see
  [Channel Health](#channel-health))
- **Sandbox** — Container lifecycle, network isolation, and execution
  (`airut/sandbox/`)

**Email channel** (`gateway/email/`):

- **EmailChannelAdapter** — Implements `ChannelAdapter` for email. Owns all
  email sub-components (listener, responder, authenticator, authorizer) via
  `from_config()` factory. `RepoHandler` accesses email functionality only
  through the adapter.
- **EmailChannelListener** — Implements `ChannelListener` for email. Manages the
  IMAP polling/IDLE loop in an internal thread with automatic reconnection
  (retried indefinitely, unless the login is rejected before it has ever
  succeeded) and health tracking. Wraps the low-level `EmailListener`.
- **EmailListener** — Low-level IMAP operations (connect, fetch, IDLE, close)
- **EmailResponder** — SMTP reply construction with threading support
- **SenderAuthenticator** — DMARC and DKIM verification (trusted headers, and
  Airut's own signature check)
- **SenderAuthorizer** — Sender allowlist checking

**Slack channel** (`gateway/slack/`):

- **SlackChannelAdapter** — Implements `ChannelAdapter` for Slack. Owns all
  Slack sub-components (listener, authorizer, thread store) via `from_config()`
  factory.
- **SlackChannelListener** — Implements `ChannelListener` for Slack. Wraps the
  Bolt SDK's `SocketModeHandler` with connection health tracking (the Socket
  Mode client's connection state, with the reason from close/error listeners on
  the underlying WebSocket).
- **SlackAuthorizer** — Authorization via workspace membership, user groups, or
  user IDs with TTL-cached API data.
- **SlackThreadStore** — Thread-to-conversation mapping with atomic JSON
  persistence.

See [slack-channel.md](slack-channel.md) for the full Slack channel spec.

### Task Lifecycle

Each incoming message creates its own `TaskState` with a **stable `task_id`**
(12-char hex UUID, generated at submission time) that never changes. After
authentication the task is assigned a `conversation_id`, but the `task_id`
remains the same. The tracker's internal `_tasks` dict is keyed by `task_id`.
Multiple tasks can share the same `conversation_id` (one per message in the
conversation).

Tasks progress through a 5-state lifecycle tracked by `TaskTracker`:

```
                    QUEUED
                      │
                      ▼
                AUTHENTICATING ──→ COMPLETED (AUTH_FAILED / UNAUTHORIZED / COALESCED)
                      │
                      ├──→ EXECUTING ──→ COMPLETED (SUCCESS / EXECUTION_FAILED /
                      │                              TIMEOUT / CHANNEL_ERROR /
                      │                              INTERNAL_ERROR / INTERRUPTED)
                      │
                      ▼  (conversation busy, no pending entry yet)
                   PENDING ──→ EXECUTING ──→ COMPLETED
```

Transition methods enforce preconditions — `set_authenticating()` requires
QUEUED, `set_pending()` requires AUTHENTICATING, `set_executing()` requires
AUTHENTICATING or PENDING. Invalid transitions return False.

Each task is assigned a `CompletionReason` when it reaches COMPLETED:

| Reason             | Meaning                                                                 |
| ------------------ | ----------------------------------------------------------------------- |
| `SUCCESS`          | Sandbox ran and produced a response                                     |
| `AUTH_FAILED`      | Sender authentication (DMARC, DKIM) or the email recipient check failed |
| `UNAUTHORIZED`     | Sender not in allowlist                                                 |
| `EXECUTION_FAILED` | Container/sandbox failure                                               |
| `TIMEOUT`          | Execution exceeded configured limit                                     |
| `CHANNEL_ERROR`    | Reply delivery failed (e.g. SMTP rate limit)                            |
| `INTERNAL_ERROR`   | Unexpected exception (e.g. git clone)                                   |
| `COALESCED`        | Message merged into an already-pending follow-up                        |
| `INTERRUPTED`      | Cut off by the gateway stopping; the user is told after the next start  |

### Per-Conversation Message Queuing

When a message arrives for a conversation that already has an active task
(QUEUED, AUTHENTICATING, PENDING, or EXECUTING), the message is queued instead
of rejected. The queue is **coalescing**: at most one `PendingMessage` exists
per conversation at any moment, regardless of how many messages arrive during
the busy window.

- The **first** arriving message during a busy window becomes the
  `PendingMessage`. Its tracker task transitions QUEUED → AUTHENTICATING →
  PENDING and stays PENDING until the active task completes and
  `_drain_pending()` picks it up.
- **Subsequent** arriving messages during the same busy window merge their body,
  `sender_display`, and receipt timestamp into the existing `PendingMessage`'s
  `coalesced_entries` field (a `list[tuple[str, float, str]]` on the base
  `ParsedMessage` dataclass, so the gateway stays channel-agnostic). Their
  tracker tasks transition QUEUED → AUTHENTICATING → COMPLETED with
  `CompletionReason.COALESCED`; the completion `detail` field records the
  pending `task_id` they merged into.

Channel adapters override `ParsedMessage.coalesce()` to also carry their
channel-specific *deferred* state into the survivor — work that has not run yet
at coalesce time. Slack merges the reaction-target timestamps, the pending
file-download URLs, and the outbound mention candidates, and appends any
catch-up thread history to the survivor's `channel_context` (only the survivor's
context reaches the prompt); email retains the merged emails' raw messages.
Because attachments are downloaded/extracted lazily in `save_attachments()`
(after the conversation layout exists), this merge is what keeps attachments on
a coalesced follow-up from being silently dropped — only the survivor's deferred
state would otherwise be processed.

Every message — coalesced or not — is rendered with a per-message attribution
header so Claude can attribute it, which matters in shared Slack threads where
several people post into one conversation. `compose_message_body()` emits
`[<sender> <timestamp>]\n<body>` per entry, separated by blank lines:

- `<sender>` is `ParsedMessage.sender_display` (falling back to the canonical
  `sender`): email uses the raw `From` header (name + address); Slack resolves
  the user ID to `DisplayName <U123>` (a bare `<U123>`, not `<@U123>`, so it
  cannot render as a live mention if echoed back).
- `<timestamp>` is rendered `YYYY-MM-DD HH:MM:SS UTC` from each message's
  `received_at` (epoch seconds, stamped by the gateway at receive time).
- When `coalesced_entries` is empty (no coalescing), the renderer synthesizes a
  single entry from the message's own `sender_display`/`received_at`/`body`, so
  a lone message gets the same header shape as a coalesced burst.

The "busy window" is exactly the period during which a `PendingMessage` for the
conversation exists in `_pending_messages[conv_id]` or an EXECUTING task for it
is active without a pending entry yet. The window closes when `_drain_pending()`
pops the pending entry; a message arriving between the pop and the popped task's
transition to EXECUTING simply creates a fresh pending entry, because
`has_active_task(conv_id)` still returns true.

There is no queue cap and no rejection path: with at-most-one pending message
per conversation by construction, a per-conversation cap would be unreachable
and a rejection completion reason would be dead. A follow-up to a busy
conversation always coalesces; it is never dropped.

Pending messages skip authentication (already verified at receive time).

### Data Flow

```
RepoHandler.start_listener()
  -> for each (channel_type, adapter) in handler.adapters:
       adapter.listener.start(submit=lambda msg: handler._submit_message(msg, adapter))
       -> ChannelListener spawns internal thread
       -> (email: EmailChannelListener connects IMAP, runs poll/IDLE loop)
       -> (slack: SlackChannelListener connects Socket Mode WebSocket)

ChannelListener thread:
  -> Message arrives on channel
  -> submit(raw_message)
    -> GatewayService.submit_message(raw_message, handler, adapter)
      -> task_id = uuid4().hex[:12]  (stable, never changes)
      -> tracker.add_task(task_id, ...)                  → QUEUED
      -> Submit to worker thread pool

GatewayService._process_message_worker()  [worker thread]:
  -> tracker.set_authenticating(task_id)                 → AUTHENTICATING
  -> ChannelAdapter.authenticate_and_parse()
    -> (email: DMARC + server's DKIM result, sender auth, Airut's DKIM
        check, recipient check, MIME parsing)
    -> (slack: workspace/group/user authorization + event payload extraction)
    -> raises AuthenticationError on failure:
       tracker.complete_task(task_id, AUTH_FAILED/UNAUTHORIZED) → COMPLETED
  -> parsed.received_at = time.time()  (stamps receipt time for attribution)
  -> tracker.update_task_display_title(task_id, authenticated_sender=...)
  -> tracker.set_conversation_id(task_id, conv_id)
  -> If conversation already active (has_active_task):
     -> If a PendingMessage already exists for this conversation:
        -> Merge body/sender_display/received_at into
           pending.parsed.coalesced_entries
        -> tracker.complete_task(task_id, COALESCED, detail=<pending_task_id>)
     -> Else (no pending yet):
        -> Enqueue PendingMessage, tracker.set_pending(task_id) → PENDING
          (executing task stays EXECUTING; pending task is a separate entry)
     -> return
  -> _execute_and_complete(parsed, task_id, ...)
    -> tracker.set_executing(task_id)                    → EXECUTING
    -> ConversationManager
      -> Initialize/resume git checkout
      -> ChannelAdapter.save_attachments()
    -> Sandbox (Task)
      -> Spawn Podman container
      -> Mount conversation directories
      -> Run claude CLI
    -> ChannelAdapter.send_reply() or send_error()
      -> outbox/ cleared once send_reply() returns (undelivered files set aside)
    -> tracker.complete_task(task_id, reason)             → COMPLETED
    -> _drain_pending(conv_id)
      -> Pop first pending message
      -> Submit _process_pending_message() to thread pool

GatewayService._process_pending_message()  [worker thread]:
  -> _execute_and_complete(parsed, task_id, ...)
    -> tracker.set_executing(task_id)                    → EXECUTING
    -> (skips authentication — already done at receive time)
    -> process_message() → CompletionReason
    -> tracker.complete_task(task_id, reason)             → COMPLETED
    -> _drain_pending(conv_id)                (chains to next pending)

RepoHandler.stop()
  -> for each adapter in handler.adapters:
       adapter.listener.stop()
       -> (email: interrupt IDLE, join thread, close IMAP connection)
       -> (slack: close Socket Mode WebSocket)
```

## Conversation State Management

### Directory Structure

Each conversation is an isolated session with git workspace and metadata.
Storage lives under the state directory (default `~/.local/state/airut/`; see
[cli.md](cli.md#configuration-paths)), in `<state dir>/<repo_id>/`.

```
{STATE_DIR}/
├── git-mirror/                  # Local git mirror for fast clones
│   └── (bare git repository)
├── conversations/                    # All conversations
│   ├── abc12345/                # Conversation ID (8-char hex)
│   │   ├── conversation.json    # Conversation metadata (NOT mounted to container)
│   │   ├── events.jsonl         # Streaming event log (NOT mounted to container)
│   │   ├── workspace/           # Git workspace (mounted at /workspace)
│   │   │   ├── .git/            # Git repository
│   │   │   └── ...              # Full project structure
│   │   ├── claude/              # Claude Code session state (mounted at /root/.claude)
│   │   ├── inbox/               # Channel attachments (mounted at /inbox)
│   │   ├── outbox/              # Files to attach to reply (mounted at /outbox)
│   │   └── storage/             # Conversation-scoped persistent data (mounted at /storage)
│   │       └── undelivered/     # Outbox files a reply could not deliver
│   └── def67890/                # Another session
│       ├── conversation.json
│       ├── events.jsonl
│       └── workspace/
```

**Key Points:**

- `conversation.json` stores conversation metadata (session IDs, reply
  summaries, model) **outside the workspace**. Owned by `ConversationStore`
  (`airut/conversation/`), written at state transitions only (not during
  streaming).
- `conversation.json` is replaced atomically and flushed to disk, so a power cut
  cannot lose the session IDs needed to resume.
- `events.jsonl` stores raw streaming JSON events as an append-only
  newline-delimited log **outside the workspace**. Owned by `EventLog`
  (`airut/sandbox/`), written during streaming. Reply groups are separated by
  blank lines.
- Session directories (claude, inbox, outbox, storage) are mounted separately
  from the workspace to keep the git repo clean
- `git-mirror/` enables fast clones by avoiding network transfer
  - Clones do NOT use `--reference` or `--shared` flags
  - These flags create `.git/objects/info/alternates` file pointing to mirror
  - When workspace is mounted in container, git cannot access paths outside the
    mount point
  - This causes "unable to find alternate object database" errors
  - Instead, we perform regular clones that copy all objects into workspace
  - All git objects are self-contained within the workspace directory
  - **Container constraint**: The workspace must be fully self-contained with no
    references to host filesystem paths outside the workspace

### Lifecycle

| Event                    | Action                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **New conversation**     | Generate 8-char ID, create `conversations/{id}/`, clone from mirror to `workspace/`                                                                                                                                                                                                                                                                                                                                                                                                           |
| **Resume conversation**  | Verify workspace exists, load session from `conversation.json`, preserve local state                                                                                                                                                                                                                                                                                                                                                                                                          |
| **User requests sync**   | Claude runs `git fetch origin && git rebase origin/main` manually in workspace                                                                                                                                                                                                                                                                                                                                                                                                                |
| **Conversation timeout** | Garbage collect conversations with no activity for 7 days (configurable via `execution.conversation_max_age_days`). After deletion, `ChannelAdapter.cleanup_conversations()` is called with the surviving conversation IDs so adapters can prune stale per-conversation state (e.g. Slack thread mappings). The housekeeping thread runs 60 seconds after boot and every 24 hours thereafter, and also prunes dangling/old container images when `execution.image_prune` is `true` (default). |

**Critical**: Conversations do NOT auto-sync with master to preserve Claude's
work in progress. User must explicitly instruct Claude to update.

## Email Protocol

### Model Selection

Users can select which Claude model to use via email subaddressing (plus
addressing):

- **Format**: `username+model@domain` (e.g., `airut+opus@example.com`,
  `airut+haiku@example.com`)
- **New conversation**: Model extracted from To address and stored in session
- **Resumed conversation**: Stored model is used; any model in To address is
  ignored
- **No model specified**: Uses `model` from server config (defaults to "opus")

**Supported models**: `opus`, `sonnet`, `haiku` (or any valid Claude Code model
name)

**Implementation**: Model is passed to Claude Code via `--model` CLI parameter,
not embedded in settings.json. Effort level is passed via `--effort` when
configured. Channel hints (e.g. email subaddressing) override the server
config's per-repo `model` for new conversations. See `spec/repo-config.md` for
the full precedence table.

**Acknowledgment**: The auto-reply confirms work has started: "I've started
working on this and will reply shortly." If a dashboard URL is configured, a
progress link is appended.

### Conversation Identification

Conversations are identified using a two-layer approach:

1. **Primary — Threading headers**: Outbound emails include a structured
   `Message-ID` of the form `<airut.{conv_id}.{timestamp}@{domain}>`. When a
   reply arrives, the `In-Reply-To` and `References` headers are scanned for
   Airut Message-IDs to extract the conversation ID. This is standards-compliant
   (RFC 5322), invisible to users, and preserved by all compliant MTAs.

2. **Fallback — Subject tag**: The `[ID:xyz123]` tag in the subject line is
   still included on all outbound emails and checked when no Airut Message-ID is
   found in headers. This covers edge cases like forwarded messages where the
   `References` chain may break.

**Resolution order** for inbound messages:

- Check `In-Reply-To` header for `<airut.{conv_id}.*>` pattern
- Check `References` header (newest first) for same pattern
- Fall back to `[ID:xyz123]` in subject
- None found → new conversation

### Message Parsing

**Body extraction** from MIME messages:

- Prefer `text/html` parts in multipart messages for reliable quote handling
- Fall back to `text/plain` when no HTML part is available
- Decode using the charset declared in the MIME part headers (e.g. `big5`,
  `iso-8859-1`), falling back to UTF-8 when no charset is declared
- HTML is converted to plain text with markdown-like formatting (bold, italic,
  links, tables, lists, headings, code blocks) via `airut/html_to_text`
- Non-multipart messages use the content type to decide: `text/html` is
  converted, everything else is used as-is

**Quote stripping** uses client-specific HTML structural markers (more reliable
than text-based heuristics) to identify quoted content. Two strategies:

*Container elements* — content inside the element is quoted:

- Outlook web/mobile: `<div id="mail-editor-reference-message-container">`
- Gmail: `<div class="gmail_quote">`
- Yahoo: `<div class="yahoo_quoted">`
- Thunderbird/Apple Mail: `<blockquote type="cite">`
- Thunderbird: `<div class="moz-cite-prefix">`

*Boundary elements* — everything from this element to end of body is quoted:

- Outlook desktop: `<div id="divRplyFwdMsg">` (the `From:/Sent:/To:/Subject:`
  header is inside this div, but the quoted body is in sibling elements)

Quote blocks followed by non-quote content (inline replies) are rendered as
markdown blockquotes (`> ` prefixed lines) so the LLM sees the context the user
replied to. Trailing quote blocks with no reply after them are replaced with
`[quoted text removed]`.

**Attachment handling**:

- Decode all attachments from MIME multipart
- Save to `conversations/{ID}/inbox/` preserving original filenames (with a `-N`
  suffix when the name is taken, see
  [Attachments are never written through a link](#channel-abstraction))
- Append to the channel context in the prompt:
  `"The user has attached files to their message, which I have saved to /inbox/: {filenames}."`

### Response Construction

**Headers** for threading:

- `Message-ID: <airut.{conv_id}.{timestamp}@{domain}>` (structured for
  header-based conversation resolution on future replies)
- `In-Reply-To: {original_message_id}`
- `References: {original_references}, {original_message_id}`
- `Subject: Re: [ID:xyz123] {original_subject}`

**Usage statistics footer**: Successful response emails include a footer with
execution statistics when available:

- Cost: API cost in USD (e.g., `Cost: $0.0123`). Shown when `ANTHROPIC_API_KEY`
  is configured (Claude Code uses API key over OAuth when both are present).
  Hidden when only `CLAUDE_CODE_OAUTH_TOKEN` is set (subscription plan).
- Web searches: Number of web search tool invocations
- Web fetches: Number of web fetch tool invocations

Example footer: `Cost: $0.0423 · Web searches: 2 · Web fetches: 1`

**Attachments and the size limit**: Outbox files are attached to the reply, but
mail servers refuse messages over a size limit. A refused reply would deliver
nothing — not even the text — and, since a failed send keeps the outbox, every
later reply in the conversation would be refused too. The limit is
`smtp.max_message_size_mb`, or the `SIZE` the SMTP server advertises (RFC 1870)
when that is lower. Attachments that would push the encoded message over it are
left out, largest first so as many files as possible still go through, and a
note between the body and the usage footer names them; they are then set aside
for the agent like any undelivered file (see
[Outbox ownership](#channel-abstraction)). If the server still refuses the
message as too large (status 5.3.4 or 5.2.3, or a bare 552), it is sent once
more without attachments, naming all of them. The channel context tells the
agent how many bytes of files fit in the configured limit so it can stay within
it. Scheduled-task delivery takes the same path.

**Dashboard link**: When `DASHBOARD_BASE_URL` is configured, acknowledgment
emails (sent when a task is queued) include a link to track progress:
`{DASHBOARD_BASE_URL}/conversation/{conversation_id}`

## Container Execution

### Volume Mount Strategy

All conversations are fully isolated with per-conversation configuration (see
also [doc/execution-sandbox.md](../doc/execution-sandbox.md) for the security
perspective):

| Mount                                               | Purpose                             | Mode       |
| --------------------------------------------------- | ----------------------------------- | ---------- |
| `{STORAGE}/conversations/{ID}/workspace:/workspace` | Conversation workspace              | Read-write |
| `{STORAGE}/conversations/{ID}/claude:/root/.claude` | Per-conversation session state      | Read-write |
| `{STORAGE}/conversations/{ID}/inbox:/inbox`         | Channel attachments                 | Read-write |
| `{STORAGE}/conversations/{ID}/outbox:/outbox`       | Files to attach to reply            | Read-write |
| `{STORAGE}/conversations/{ID}/storage:/storage`     | Conversation-scoped persistent data | Read-write |

**Complete isolation:** Each conversation has its own workspace and session
state. No host directories (SSH keys, gitconfig, gh config) are mounted. All
session-specific directories (claude state, inbox, outbox, storage) live outside
the git workspace to keep it clean. The container filesystem is ephemeral —
everything outside the mounted directories is destroyed after each task
execution.

**Claude Code settings:** The `.claude/settings.json` file is version-controlled
in the repository and mounted as part of the workspace. It contains static
settings like attribution preferences.

**Git authentication:** The container image includes a static `.gitconfig` that
uses `gh auth git-credential` as the credential helper, which authenticates via
`GH_TOKEN` environment variable. This eliminates the need for SSH keys or host
git configuration.

**Git identity:** The container uses static values (`Airut` / `airut@airut.org`)
for git user name and email, configured in the Dockerfile.

### Container Environment Variables

The executor passes environment variables to the container from the credential
pools in the server config: `secrets`, `masked_secrets`, `signing_credentials`,
and `github_app_credentials`. All credential pool entries auto-inject by their
key name. Only entries with non-empty resolved values are passed.

See [repo-config.md](repo-config.md) for the full schema and priority ordering.

**Note:** `conversation.json` and `events.jsonl` are stored in
`{STORAGE}/conversations/{ID}/` and are **NOT** mounted to the container,
ensuring session metadata and event logs cannot be modified by Claude.

### Security Isolation

- **Complete conversation isolation**: Each conversation has its own workspace,
  claude session state, inbox, outbox, and storage with no shared state
- **No host mounts**: No SSH keys, host gitconfig, or credential files mounted
  from host
- **Environment-only authentication**: All credentials (Claude API, GitHub
  token, R2, etc.) passed via environment variables
- **Read-write workspace**: Container can only modify conversation-specific
  directories
- **Network allowlist**: Containers on internal network with transparent
  DNS-spoofing proxy (see [network-sandbox](../doc/network-sandbox.md))
- **Resource limits**: Timeout configurable per-repo (default 300 seconds)

### Image Build Strategy

Container images use a two-layer build (repo base + server overlay) with
content-addressed caching and 24-hour staleness rebuilds. See
[image.md](image.md) for full details.

Images are built at task start (not service startup), so Dockerfile changes take
effect after merging to main without a server restart.

### Session Resumption

The service stores conversation metadata in `conversation.json` within each
conversation directory (`{STORAGE}/conversations/{ID}/conversation.json`),
outside the container workspace. This file contains the conversation_id, model,
effort, and an ordered list of reply summaries (each with session_id, timestamp,
duration_ms, total_cost_usd, num_turns, is_error, usage, request_text,
response_text). It is managed by `ConversationStore` (`airut/conversation/`) and
written only at state transitions.

**Resumption flow**:

1. Before execution, load session metadata from `conversation.json`
2. If a previous session_id exists, pass `--resume {session_id}` to Claude
3. After execution, record the new reply summary for future resumption
4. Claude maintains conversation context across messages

**Unresumable session recovery**: When a resumed session fails due to an
unresumable error, the service automatically retries with a fresh session. The
recovery prompt includes the agent's last successful response for continuity and
instructs the agent to check the workspace for ongoing work and be transparent
about the context loss. Two classes of errors trigger this recovery:

- **Prompt too long** — context compaction boundary exceeded ("Prompt is too
  long" in stdout)
- **Session corrupted** — API 4xx client errors (e.g., `invalid_request_error`
  from mismatched `tool_use_id`/`tool_result` pairs) indicating the session
  state is invalid and cannot be resumed

See `airut/conversation/conversation_store.py` for the `ConversationStore` and
`ConversationMetadata` data model.

### Actions History

The service captures Claude's full actions history using streaming JSON output
(`--output-format stream-json --verbose`). Events are stored in `events.jsonl`
as an append-only newline-delimited JSON stream, managed by `EventLog`
(`airut/sandbox/event_log.py`). Each event is written as a single line during
streaming, and reply groups are separated by blank lines. Events are displayed
in the dashboard's actions viewer (`/conversation/{id}/actions`).

## Configuration

All configuration lives in the **server config** (`~/.config/airut/airut.yaml`).
This includes deployment infrastructure, channel credentials, operator controls,
per-repo settings (model, effort, resource limits, network sandbox toggle), and
credential pools. Values use `!env` tags to resolve from environment variables.
A `.env` file next to the config file (typically `~/.config/airut/.env`) is
automatically loaded, as is one in the working directory if present, before
resolving tags.

Repository-side files that remain in `.airut/`:

- `.airut/network-allowlist.yaml` — read from the git mirror's default branch
- `.airut/container/Dockerfile` — repo-defined container base image

See [repo-config.md](repo-config.md) for the full per-repo schema and loading
flow.

## Security Model

### Authentication and Authorization

Each channel implements its own authentication and authorization model
appropriate to the transport:

- **Email**: DMARC and the server's DKIM result on trusted
  `Authentication-Results` headers, then sender allowlist matching, then Airut's
  own DKIM verification, then (by default) the check that the message's `To` or
  `Cc` names the channel. See [authentication.md](authentication.md).
- **Slack**: Pre-authenticated via Socket Mode WebSocket (app-level token), then
  authorization via workspace membership, user group, or user ID rules. See
  [slack-channel.md](slack-channel.md#authorization-model).

Both channels enforce deny-by-default (at least one rule must match) and
separate authentication from authorization.

### Credential Management

- **Claude credentials**: `CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY`
  configured in `secrets` (auto-injected as env vars)
- **Email credentials**: Either password auth or Microsoft OAuth2 (XOAUTH2):
  - **Password auth**: `password: !env EMAIL_PASSWORD` in server config
  - **Microsoft OAuth2**: `email.microsoft_oauth2:` block with `tenant_id`,
    `client_id`, and `client_secret` (all supporting `!env` tags). Uses MSAL
    Client Credentials flow with XOAUTH2 SASL mechanism for both IMAP and SMTP.
    When OAuth2 is configured, the `password` field is optional.
- **Slack credentials**: Bot token (`xoxb-...`) and app-level token (`xapp-...`)
  in server config under `slack.bot_token` and `slack.app_token`. Both support
  `!env` tags and are registered with `SecretFilter` for log redaction. See
  [slack-channel.md](slack-channel.md#credential-management).
- **Git credentials**: `GH_TOKEN` in a credential pool (e.g.
  `github_app_credentials` or `masked_secrets`) with `gh auth git-credential`
  helper (no SSH keys mounted)
- **AI service credentials**: Configured in `secrets` or `masked_secrets` (e.g.,
  `GEMINI_API_KEY: !env GEMINI_API_KEY`)

No host credential files are mounted — all authentication uses environment
variables passed via the config file. See `config/airut.example.yaml` for the
full list.

### Service Logging

The service log records metadata only: sender and recipient addresses, Slack
user and channel IDs, conversation and task IDs, Message-IDs, models, attachment
names and sizes, outcomes, and errors. Message content — prompts, message
bodies, email subjects (they become part of the prompt), and Claude's output —
is never logged; it is stored only in the conversation directory.

The handler set up by `configure_logging()` carries `SecretFilter`, which
replaces every registered secret with `[REDACTED]` in the fully rendered record:
the message with arguments of any type, exception tracebacks, and stack traces.

### Attack Surface

| Risk                  | Mitigation                                                                               |
| --------------------- | ---------------------------------------------------------------------------------------- |
| Unauthorized access   | Per-channel auth: DMARC + DKIM + sender allowlist (email), workspace/group rules (Slack) |
| Identity spoofing     | DMARC + DKIM (email), platform-enforced identity via Socket Mode (Slack)                 |
| Command injection     | Claude Code runs in isolated container                                                   |
| Data exfiltration     | Network allowlist via mitmproxy (see [network-sandbox](../doc/network-sandbox.md))       |
| Resource exhaustion   | Execution timeout + conversation GC                                                      |
| Malicious attachments | Saved to `inbox/`, Claude decides how to handle                                          |

## Error Handling

### Git Failures

- **Clone fails**: Reply "System Error: Could not initialize workspace"
- **Repo corruption**: Auto-delete conversation directory, retry clone

### Container Failures

- **Podman crash**: Reply with stderr logs
- **Timeout**: Kill container, reply "Execution timed out after 300 seconds"
- **Build failure**: Reply "System Error: Container image unavailable"

### Channel Failures

**Email:**

- **IMAP disconnect**: Retry indefinitely with capped exponential backoff (10s,
  30s, 90s, 270s, then every 300s). The backoff resets only after a successful
  fetch, so a server that accepts the login but fails every fetch is not retried
  at the shortest delay. Unexpected errors in the listener loop are retried the
  same way rather than stopping the listener. The channel reports `DEGRADED`,
  with the latest error, until it reconnects.
- **IMAP unreachable at startup**: If the listener's first connection fails with
  a connection error (refused, timed out, name lookup, connection dropped; with
  Microsoft OAuth2, also the identity platform being unreachable) after
  `connect_retries` attempts, the listener starts anyway, `DEGRADED`, and
  reconnects in the background with the same backoff as after a disconnect.
  Startup moves on to the repo's other channels and to the next repos.
- **IMAP login rejected**: The IMAP server refusing the login (other than with
  the temporary-failure code `[UNAVAILABLE]`), or Microsoft OAuth2 refusing to
  issue a token, is not retried within a connect. Until the credentials have
  worked once, it fails the repo: at startup the repo fails to start, and a
  listener that started without a connection stops, `FAILED`, on its first
  rejected login (which makes the repo `FAILED`; as with any listener that fails
  after starting, the repo's other channels keep running). This is a
  configuration error, and repeating the login risks the server blocking the
  gateway's address for every repo. A listener that has logged in before backs
  off as for a disconnect.
- **IMAP IDLE error** (including the server closing the connection in IDLE):
  After at least a minute in IDLE (e.g. the server dropped a long-idle
  connection), reconnect right away. Sooner than that, back off as for a
  disconnect instead, so a server that keeps failing IDLE is not hit with
  back-to-back logins; that backoff resets once an IDLE cycle completes or IDLE
  has run for a minute.
- **SMTP send failure**: Log error, retry once, then mark conversation as
  failed. A server that stops responding counts as a failure after two minutes.
- **Parse error**: Reply "Could not parse your message. Please resend."

**Slack:**

- **WebSocket disconnect**: Bolt SDK auto-reconnects indefinitely. The listener
  derives its health from the Socket Mode client's connection state (the SDK can
  drop a connection, and fail to restore it, without firing close or error
  events), so it reports `DEGRADED` until reconnected
- **Slack API failure**: Log error, reply with error message in thread
- **Rate limiting**: Handled by Slack SDK's built-in retry logic

### Interrupted Tasks

A task can be cut off by a shutdown (including a deploy or update), a crash, or
a power cut. The user is told **after the next start**, never while stopping:
there may be no time then, and a crash leaves no chance.

**Journal.** Every accepted message has a record in
`<state dir>/unfinished-tasks/` from before it is queued until the user has been
told its outcome, or telling them failed for another reason than a shutdown, so
whatever is there at startup was interrupted. Records are flushed to disk. This
covers messages in every state: queued for a worker, pending behind a busy
conversation, and running. Scheduled runs are recorded from when Claude is about
to run. An authenticated message's record holds only where to reply, not its
body. A message not authenticated yet is stored as received, since its sender
must be authenticated before anything is sent to them.

Email is fetched without marking it read. Each message is then marked read,
recorded, and deleted from the server, in that order. Messages not yet marked
when the gateway stops are fetched again after the restart. Marking comes first
so that a failing connection cannot make the same message run twice. The price
is a brief gap: a message cut off between being marked and recorded stays on the
server, read, and gets no answer.

**While stopping**, failures are attributed to the shutdown, because a container
killed by it looks the same as one that failed: the task ends as `INTERRUPTED`,
nothing is sent, and its record stays. Tasks that succeed or reach their own
time limit during the grace period reply as usual; if that reply cannot be
delivered, the task counts as interrupted too. So does a message failing
authentication while stopping, as the network may be gone; it is authenticated
again after the next start.

**At startup**, before any listener runs, each interrupted conversation is
repaired: the unfinished reply is recorded with the session ID from
`events.jsonl`, so that the next message resumes that session. This requires the
session's transcript to exist, since resuming a session without one fails. A
repo that fails to initialize is handled when a config reload adds it. Once the
channels are up, each user gets one of two notices, as a reply in the same
thread:

- The agent had started and its session can be resumed: *"Airut was restarted
  for maintenance while your task was running. Work so far is saved; reply to
  continue."*
- Otherwise, as no session has seen the message: *"Airut was restarted for
  maintenance before it started on your message. Please send it again."*

Messages stored as received are authenticated at this point, once their channel
is connected; senders who fail get no answer, as usual. Interrupted messages are
not run again automatically.

Notices that cannot be sent are retried with exponential backoff (10 s doubling
to 1 h), across restarts, until the record is a week old. A crash between
sending a reply and removing its record can cause a superfluous notice; the
opposite, silence, is what the journal exists to prevent.

### Channel Health

Listeners expose health only through the `ChannelListener.status` property. A
gateway thread (`ChannelHealthMonitor`) polls it every few seconds and sets the
status of each started repo (`LIVE` or `DEGRADED`) from its listeners:

- `FAILED` if any listener has failed
- `DEGRADED` if any listener is otherwise not connected (reconnecting, or not
  yet connected)
- `LIVE` when all listeners are connected

The repo's `error_type` and `error_message` describe the channels responsible
and are cleared once it is live again. Reload states (`RELOAD_PENDING`,
`RELOADING`) take precedence, and a `FAILED` repo stays failed until a reload or
restart replaces its listeners. A repo whose listener fails to start is `FAILED`
from the outset (see [dashboard.md](dashboard.md#graceful-repo-initialization)).
Once a repo's listeners have started, its status is set from their health right
away, so a repo whose listener started without a connection is `DEGRADED` from
the outset.

### Conversation Limit

**Hard limit**: 100 active conversations. When limit reached, garbage collect
oldest inactive conversations.

## Design Rationale

### Why Git Clones Instead of Shared Repo?

- **Isolation**: Each conversation can modify files without conflicts
- **State preservation**: Claude's changes persist across messages
- **Rollback**: Can delete corrupted conversation without affecting others
- **Audit trail**: Each conversation has independent git history

### Why Ephemeral Containers?

The container filesystem (outside mounted directories) is rebuilt from the
repository's default branch at every task start. This enables a self-service
workflow: the agent can propose changes to its own environment (Dockerfile,
network allowlist) via a PR, and once the user merges it, the next task
automatically runs with those changes. Persistent mounts (`/workspace`,
`/storage`, etc.) preserve conversation state across this rebuild cycle.

### Why Podman Instead of Direct Execution?

- **Security**: Isolates Claude Code with `--dangerously-skip-permissions`
- **Resource limits**: Container timeout prevents runaway processes
- **Consistency**: Same environment as interactive usage
- **Credential isolation**: Each conversation has separate Claude session

### Why Messaging Channels Instead of Web UI?

- **Asynchronous**: User doesn't need to wait for Claude's response
- **Accessible**: Works from existing tools (email clients, Slack)
- **Stateful**: Thread-based channels provide natural conversation history
- **Simple**: No custom client needed, no authentication UI

### Why Quote Stripping?

- **Token efficiency**: Prevent exponential growth of quoted history
- **Focus**: Claude sees new instructions prominently, with quoted context only
  when the user replied inline to specific points
- **Context preservation**: Email headers maintain threading for user

## Parallel Execution

The service supports processing multiple conversations concurrently using a
thread pool.

### Thread Pool Architecture

- **Worker pool**: `ThreadPoolExecutor` with configurable size
  (`execution.max_concurrent`, default: 3)
- **Message flow**: Channel listeners run in internal threads; messages are
  submitted to the worker pool for parallel execution
- **Graceful shutdown**: Stops listeners, then waits for pending executions
  against a single deadline (`execution.shutdown_timeout`, default: 60 s),
  including follow-up messages drained into the pool during the wait. The
  sandbox is torn down only after the wait, so running tasks keep their network
  during the grace period; sandboxed tasks still running at the deadline are
  terminated by that teardown. The grace period covers signals sent to the
  gateway process alone (as with the systemd unit's `KillMode=mixed`); Ctrl-C in
  a terminal signals the whole process group, including the `podman run`
  clients, which forward it to the task containers. What does not finish is
  handled as described under [Interrupted Tasks](#interrupted-tasks).
- **Signal handling**: The `SIGINT`/`SIGTERM` handler calls `stop()` on the main
  thread, as does `main()`'s cleanup. A signal handler can run while the main
  thread holds a lock, and the locks are not re-entrant, so main-thread code
  outside `stop()` must not hold, or `Event.wait()` on, anything `stop()`
  acquires. `stop()` records its entry before taking any lock, so a signal that
  lands inside `stop()` returns at once. After boot, the main thread idles by
  acquiring a plain lock that `stop()` releases, rather than waiting on the
  shutdown event, whose internal lock `stop()` takes to set it. The acquire
  times out periodically (sub-second) and retries: the kernel may deliver a
  process-directed signal to any thread (in practice, often while other threads
  are spawning subprocesses), and CPython then only flags it until the main
  thread next runs bytecode, so an untimed acquire would never run the handler.
- **Submission**: Every task's work (incoming message, drained follow-up,
  scheduled run) goes through `GatewayService.submit_task()`, which submits to
  the `WorkerPool`. The pool owns the executor, the futures tracked for the
  shutdown drain, and the lock that serializes submissions with replacing the
  executor (server reload) or detaching it (`stop()`), so work never lands on an
  executor that has been shut down. If the pool is not running (not started yet,
  or shut down by `stop()`), the tracker task is completed as `INTERNAL_ERROR`
  rather than left active, since an active task blocks deferred config reloads.

### Concurrency Safety

| Component           | Strategy                                                                 |
| ------------------- | ------------------------------------------------------------------------ |
| IMAP operations     | Main thread only (IMAP not thread-safe)                                  |
| Container execution | Per-conversation locks prevent parallel processing of same conversation  |
| Image builds        | Serialized via `ImageCache._lock`; cached by content hash with staleness |
| Executor pool       | Submissions serialized with pool replacement (reload) and detach (stop)  |

### Per-Conversation Serialization

Messages to the same conversation are serialized via the coalescing pending
queue. Each arriving message has its own `TaskState` in the tracker (keyed by
its stable `task_id`) so the dashboard shows the full audit trail; the queue
itself holds at most one `PendingMessage` per conversation.

1. Worker checks `tracker.has_active_task(conv_id)` after authentication.
2. If no active task: message proceeds to execution.
3. If active and **no** `PendingMessage` exists yet for the conversation:
   enqueue a fresh `PendingMessage`, transition the tracker task to PENDING,
   free the worker thread. The pending task's `conversation_id` is set so it
   appears in the dashboard alongside the executing task.
4. If active and a `PendingMessage` already exists: merge the new message's
   body/`sender_display`/`received_at` into `pending.parsed.coalesced_entries`,
   transition the new tracker task to COMPLETED with
   `CompletionReason.COALESCED` (and a `detail` pointing at the pending task ID
   for dashboard linking), free the worker thread. No new `PendingMessage` is
   created.
5. On completion: `_drain_pending()` pops the single pending entry (if any) and
   submits it. `_process_pending_message` composes the prompt body via
   `compose_message_body()`, which renders the per-message attribution header
   (from `coalesced_entries` when present, otherwise a single synthesized
   entry).

This avoids blocking worker threads on conversation locks. With explicit
queuing, worker slots are only consumed during actual execution, not while
waiting for a conversation to become free. Coalescing ensures bursts of short
user messages produce a single, coherent follow-up reply rather than one reply
per message.

## Scheduler

The `Scheduler` is a service-level component (not a channel adapter) that
manages periodic task execution. It maintains resolved schedules per repo,
dispatches due tasks to the shared `ThreadPoolExecutor`, and supports live
config reload via `rebuild_repo()` / `remove_repo()`.

See [periodic-tasks.md](periodic-tasks.md) for the full specification.

## Future Enhancements

None currently planned. Previous items (rich HTML email, task stop/cancel) have
been implemented.

## Not In Scope

- **Web UI for task submission**: Channel-based interfaces only (email, Slack)
- **Real-time chat**: Channels are asynchronous
- **Collaboration**: Single authorized sender per deployment
- **Conversation export**: Use git log for audit trail
