# Architecture

Airut is a protocol-agnostic gateway for headless Claude Code interaction. It
supports email and Slack as channels — send instructions, receive results, reply
to continue the conversation. The architecture separates channel-specific
protocol handling from the core orchestration, allowing multiple channels to
operate simultaneously for the same repository.

<!-- mdformat-toc start --slug=github --no-anchors --maxlevel=6 --minlevel=2 -->

- [Concepts](#concepts)
- [Technical Architecture](#technical-architecture)
  - [Component Overview](#component-overview)
  - [How It Maps to the Concepts](#how-it-maps-to-the-concepts)
  - [Sandbox Concept Mapping](#sandbox-concept-mapping)
  - [Authentication and Authorization](#authentication-and-authorization)
  - [Request Flow](#request-flow)
  - [Email Channel](#email-channel)
  - [Slack Channel](#slack-channel)
  - [Storage Structure](#storage-structure)
  - [Multi-Repository Architecture](#multi-repository-architecture)
  - [Configuration](#configuration)
  - [Scheduled Tasks](#scheduled-tasks)
- [Key Design Decisions](#key-design-decisions)
  - [Channel Interfaces](#channel-interfaces)
  - [Container Isolation](#container-isolation)
  - [File-Based State](#file-based-state)
  - [Multi-Repository Support](#multi-repository-support)
- [Limitations](#limitations)
- [Further Reading](#further-reading)

<!-- mdformat-toc end -->

## Concepts

Airut organizes work around four concepts:

- **Channel** — a messaging protocol through which users interact with the
  agent. A channel delivers authenticated and authorized messages, associates
  them with conversations using channel-native identifiers, and sends replies
  back through the same protocol. Email uses DMARC and DKIM for authentication,
  sender allowlists for authorization, and message headers for conversation
  threading. Slack uses platform-enforced identity via Socket Mode,
  authorization rules for access control, and thread IDs for conversation
  mapping. Channels are independent — a repository can have one or both active
  simultaneously.
- **Conversation** — a message thread from a channel. One thread = one
  conversation, identified by an 8-character hex ID. A conversation owns a git
  workspace, persistent Claude session state, and a sandboxed execution
  environment. Tasks within a conversation execute serially — only one task runs
  at a time. Parallelism occurs across different conversations, not within one.
- **Task** — an individual execution within a conversation. Each inbound message
  triggers one task. A conversation contains one or more tasks, executed one at
  a time in the order received.
- **Session** — Claude Code's persistent context, identified by a `session_id`
  stored in `conversation.json`. Used with `--resume` to continue Claude's
  context across tasks within a conversation.

```
Channel (email or Slack)
    │
    ▼
┌─────────────────────────────────────────────────────────────────────┐
│                        Conversation                                 │
│                                                                     │
│   ┌─────────────────┐    ┌─────────────────┐    ┌───────────────┐   │
│   │  Git Checkout   │ +  │  Claude Code    │ +  │   Sandbox     │   │
│   │  (workspace)    │    │  Session        │    │   (network,   │   │
│   │                 │    │  (context)      │    │   container)  │   │
│   └─────────────────┘    └─────────────────┘    └───────────────┘   │
│                                                                     │
│   ┌─────────┐  ┌─────────┐  ┌─────────┐                             │
│   │ Task 1  │→ │ Task 2  │→ │ Task 3  │→ ...  (serial execution)    │
│   └─────────┘  └─────────┘  └─────────┘                             │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

Reply to continue the conversation. The agent picks up where it left off with
full context of previous work.

## Technical Architecture

This section describes how the implementation realizes the concepts above.

### Component Overview

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           GatewayService                                │
│                                                                         │
│  ┌──────────────────────────────────────────────────────────────────┐   │
│  │                    RepoHandler (per repository)                  │   │
│  │                                                                  │   │
│  │  Listener ──▶ ChannelAdapter.authenticate_and_parse()            │   │
│  │       │                                         │                │   │
│  │       │       ConversationManager ◀─────────────┘                │   │
│  │       │                  │                                       │   │
│  │       │       Sandbox (airut/sandbox/) ◀─────────────────┐       │   │
│  │       │                  │                               │       │   │
│  │       ▼                  ▼                               │       │   │
│  │  ChannelAdapter ◀──── Task execution ◀──── ProxyManager (int.)   │   │
│  │  .send_reply()                                                   │   │
│  └──────────────────────────────────────────────────────────────────┘   │
│                                                                         │
│  ┌─────────────────┐  ┌─────────────────┐  ┌────────────────────────┐   │
│  │ ThreadPool      │  │ TaskTracker     │  │ Dashboard (optional)   │   │
│  │ (concurrency)   │  │ (monitoring)    │  │                        │   │
│  └─────────────────┘  └─────────────────┘  └────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
```

Components are scoped to different levels of the system. The scope determines
each component's lifetime and what resources it can access.

**Service-scoped** — one instance per server process, shared across all repos:

- **GatewayService** — Top-level orchestrator that manages repo handlers, shared
  thread pool, dashboard, and graceful shutdown
- **Sandbox** (`airut/sandbox/`) — Manages container execution, proxy
  infrastructure, execution context state, and image builds. The sandbox library
  is also used by the standalone `airut-sandbox` CLI for running commands in CI
  pipelines (see [ci-sandbox.md](ci-sandbox.md))
- **ThreadPool** — Limits concurrent task execution across repositories
- **TaskTracker** — Tracks task status for dashboard and monitoring
- **Dashboard** — Optional web UI for viewing conversations and network logs

**Repo-scoped** — one instance per repository, lives for the server lifetime:

- **RepoHandler** — Per-repository component that owns all repo-scoped
  components below
- **ChannelAdapter** — Protocol-specific message handling (authentication,
  parsing, replies). Email: `EmailChannelAdapter` wraps the listener,
  authenticator, authorizer, and responder. Slack: `SlackChannelAdapter` wraps
  the listener, authorizer, and thread store.
- **Channel Listener** — Receives inbound messages. `EmailListener` polls IMAP
  (or uses IDLE); `SlackChannelListener` receives events over Socket Mode
  WebSocket.
- **ConversationManager** — Creates/resumes conversations, manages git mirror
  and workspaces
- **Sandbox Task** — Per-execution task created by the Sandbox; runs Claude Code
  in a container with proxy, mounts, and execution context management
- **GitMirrorCache** — Bare mirror repository for fast local clones

**Conversation-scoped** — created when a new email thread starts, persists
across all tasks in that conversation:

- **Conversation directory** — Contains workspace, Claude state, inbox/outbox
- **Git workspace** — Full clone from the git mirror
- **Claude session state** — `conversation.json` (metadata), `events.jsonl`
  (streaming events), and `/root/.claude` state for `--resume` across tasks
- **Conversation lock** — Serializes task execution within a conversation

**Task-scoped** — created when processing an inbound message, destroyed when the
task completes:

- **Container process** — Podman container running Claude Code
- **Proxy container** — mitmproxy instance enforcing the network allowlist
- **Internal network** (`airut-conv-{id}`) — Routes container traffic through
  the proxy. Named by conversation ID since serial execution means at most one
  task uses it at a time.

### How It Maps to the Concepts

| Concept            | Implementation                                                  |
| ------------------ | --------------------------------------------------------------- |
| Conversation       | Conversation ID + conversation directory                        |
| Git checkout       | `ConversationManager` clones from git mirror                    |
| Claude session     | Session ID stored in `conversation.json`, passed via `--resume` |
| Container sandbox  | `Sandbox`/`Task` runs Podman with controlled mounts             |
| Network sandbox    | `ProxyManager` (internal to sandbox) enforces allowlist         |
| Parallel execution | `ThreadPoolExecutor` with configurable `max_concurrent`         |

### Sandbox Concept Mapping

The sandbox library (`airut/sandbox/`) is protocol-agnostic — it knows nothing
about email, conversations, or gateway-specific layouts. The gateway bridges its
own concepts to the sandbox's neutral interface:

| Gateway concept  | Sandbox concept         | Mapping                                  |
| ---------------- | ----------------------- | ---------------------------------------- |
| Conversation ID  | `execution_context_id`  | Passed to `create_task()`                |
| Conversation dir | `execution_context_dir` | Gateway builds paths, sandbox uses them  |
| Inbound message  | `Task.execute()` call   | One message → one `execute()` invocation |

The `execution_context_id` is an opaque string to the sandbox — it scopes
execution context state and network resources without knowing that it represents
a conversation. See [spec/sandbox.md](../spec/sandbox.md) for the sandbox's own
API documentation.

### Authentication and Authorization

The channel adapter is responsible for authenticating and authorizing inbound
messages before the core processes them. This is a single
`authenticate_and_parse()` call that returns a `ParsedMessage` on success or
`None` to reject the message. The core does not know how authentication works —
it only sees the result.

Each channel implements authentication differently:

- **Email** uses a two-layer approach (see [Email Channel](#email-channel)
  below): `SenderAuthenticator` verifies identity via DMARC and a DKIM signature
  by the sender's domain, and `SenderAuthorizer` checks the sender against the
  repository's allowlist.
- **Slack** uses platform-enforced identity (see [Slack Channel](#slack-channel)
  below): Socket Mode guarantees sender identity, then `SlackAuthorizer` checks
  the user against authorization rules.

### Request Flow

```
Inbound message
    │
    ▼
Listener ──▶ ChannelAdapter.authenticate_and_parse()
    │              │
    │              ├──▶ Returns ParsedMessage or None (rejected)
    │              │
    ▼              ▼
ConversationManager
    │
    ├──▶ Resolve conversation ID, or generate new ID
    │
    ├──▶ Create conversation directory, or resume existing
    │
    ├──▶ Clone workspace from git mirror (new) or reuse (resume)
    │
    ├──▶ ChannelAdapter.save_attachments() ──▶ inbox/
    │
    ▼
Sandbox (airut/sandbox/)
    │
    ├──▶ Build container image (cached by content hash)
    │
    ├──▶ Create Task with mounts, env, session dir
    │
    ├──▶ Prepend channel context to prompt (gateway layer)
    │
    ├──▶ Task.execute():
    │        Start proxy (network sandbox)
    │        Run Claude Code container with mounts:
    │            /workspace  ← conversation workspace
    │            /inbox      ← channel attachments
    │            /outbox     ← files to attach to reply
    │        For existing sessions, pass --resume {session_id}
    │        Capture output, classify outcome
    │        Stop proxy
    │
    ▼
ChannelAdapter.send_reply()
    │
    ▼
Listener cleanup
```

### Email Channel

The email channel (`gateway/email/`) implements `ChannelAdapter` as
`EmailChannelAdapter`, wrapping the email-specific components:

- **EmailListener** — IMAP polling (or IDLE) for incoming messages
- **SenderAuthenticator** — DMARC and DKIM verification (trusted headers, and
  Airut's own signature check)
- **SenderAuthorizer** — Sender allowlist checking
- **EmailResponder** — SMTP reply construction with threading headers

**Email lifecycle:** Airut treats the IMAP inbox as a work queue. Once it has
recorded a message on disk, it permanently deletes the message from the inbox,
whether processing it succeeds or not. This is why each repository requires a
dedicated email account — Airut will process and delete every message it finds.

**Email request flow** (channel-specific detail within the generic flow above):

```
IMAP inbox
    │
    ▼
EmailListener (poll or IDLE)
    │
    ├──▶ Record message in the task journal, delete it from the IMAP inbox
    │
    ├──▶ SenderAuthenticator (DMARC, server's DKIM result)
    │
    ├──▶ SenderAuthorizer (allowlist check)
    │
    ├──▶ SenderAuthenticator (Airut's own DKIM check; keeps only the
    │      header fields the signature covers)
    │
    ├──▶ Recipient check (To or Cc names the channel)
    │
    ├──▶ Parse MIME body, strip quotes, decode attachments
    │
    ├──▶ Extract conversation ID from headers or subject [ID:...]
    │
    ├──▶ Extract model hint from subaddressing (user+opus@...)
    │
    ▼
    ... (generic flow: ConversationManager → Sandbox → Task) ...
    │
    ▼
EmailResponder
    │
    ├──▶ Format response with Claude output
    │
    ├──▶ Attach files from /outbox (leaving out any over the size limit)
    │
    ├──▶ Set In-Reply-To, References for threading
    │
    ▼
SMTP send
    │
    ▼
Gateway clears /outbox (files are sent once, not on every later turn),
moving any it could not deliver to /storage/undelivered for the agent
```

See [email-setup.md](email-setup.md) for configuration and
[spec/authentication.md](../spec/authentication.md) for the full authentication
specification.

### Slack Channel

The Slack channel (`gateway/slack/`) implements `ChannelAdapter` as
`SlackChannelAdapter`, wrapping the Slack-specific components:

- **SlackChannelListener** — Socket Mode WebSocket connection via Bolt SDK;
  handles the DM surface (Assistant middleware) and the channel surface
  (`app_mention` + `message` handlers with allowlist, dedup, and a
  sticky-thread/mention pre-filter)
- **SlackAuthorizer** — Authorization rule evaluation with cached user/group
  data
- **MentionResolver** — Resolves inbound Slack mention tokens to display names
  and rewrites outbound `@name`/`#name`/`@group` back to Slack references
- **ThreadHistory** — Replays channel thread history into the prompt: the prior
  thread on a mid-thread mention, or (with `sticky_threads: false`) the messages
  posted since the previous mention
- **SlackMrkdwnRenderer** — Converts CommonMark to Slack `mrkdwn`
- **SlackThreadStore** — Persistent mapping between Slack threads and Airut
  conversation IDs

**Slack uses Agents & AI Apps mode** for DMs, which replaces the standard bot DM
interface with a Chat tab and History tab. It also engages in public/private
channels when `@`-mentioned. Every interaction is threaded — each thread maps to
one Airut conversation.

**Slack request flow** (channel-specific detail within the generic flow above):

```
Socket Mode WebSocket
    │
    ▼
SlackChannelListener (Bolt SDK event handlers)
    │
    ├──▶ DM surface (Assistant middleware):
    │      ├─ assistant_thread_started → greeting + "is getting ready..." status
    │      └─ user_message → dispatch to worker thread
    │
    ├──▶ Channel surface (app_mention + message):
    │      ├─ drop bot-authored / subtyped events
    │      ├─ channel allowlist + (channel, ts) dedup
    │      └─ engage on @-mention or, unless sticky_threads: false, in an
    │         already-engaged thread
    │
    ▼
SlackChannelAdapter.authenticate_and_parse()
    │
    ├──▶ SlackAuthorizer (baseline checks + rule evaluation)
    │
    ├──▶ Channel: add :eyes: ack reaction once authorized
    │
    ├──▶ Resolve inbound mention tokens; on a mid-thread mention, replay
    │     prior thread context via conversations.replies (≤200 messages);
    │     with sticky_threads: false, a mention in an engaged thread
    │     replays the messages posted since the previous mention
    │
    ├──▶ Look up conversation ID from thread store, or generate new
    │
    ▼
    ... (generic flow: ConversationManager → Sandbox → Task) ...
    │
    ├──▶ report_phase(): set "is working on this..." status during the prep
    │     window (DM); clear it before the run; swap the channel :eyes: ack to
    │     :white_check_mark: / :x: on completion
    │
    ▼
SlackChannelAdapter.send_reply()
    │
    ├──▶ Render Markdown to Slack mrkdwn (tables → code blocks, em-dash rules),
    │     rewriting outbound mentions against the thread's candidate set
    │
    ├──▶ Split long messages, post via the text parameter; upload a
    │     response.md file when a body splits into more than five chunks
    │
    ├──▶ Upload files from /outbox
    │
    ├──▶ Set thread title from the first message (DM only; skipped in channels)
    │
    ▼
Gateway clears /outbox (files are sent once, not on every later turn),
moving any it could not deliver to /storage/undelivered for the agent
    │
    ▼
Done (thread mapping persisted for future messages)
```

See [slack-setup.md](slack-setup.md) for configuration and
[spec/slack-channel.md](../spec/slack-channel.md) for the full specification.

### Storage Structure

Each conversation maps to a directory under the state dir (default
`~/.local/state/airut/<repo_id>/`; see
[Custom Paths](deployment.md#custom-paths)):

```
{state_dir}/
├── git-mirror/              # Bare mirror for fast clones
└── conversations/
    └── {conversation-id}/       # 8-char hex ID
        ├── conversation.json    # Session metadata (NOT mounted to container)
        ├── events.jsonl         # Streaming events (append-only)
        ├── network-sandbox.log  # Proxy request log (allowed/blocked)
        ├── workspace/           # Git checkout → /workspace
        ├── claude/              # Claude state → /root/.claude
        ├── inbox/               # Attachments → /inbox
        ├── outbox/              # Reply files → /outbox
        └── storage/             # Persistent scratch space → /storage
            └── undelivered/     # Outbox files a reply could not deliver
```

The git mirror is refreshed before each task starts. After refreshing, the
container Dockerfile (`.airut/container/Dockerfile`) and network allowlist
(`.airut/network-allowlist.yaml`) are read from the mirror's default branch.
Workspaces are full clones (no shared objects) for isolation.

### Multi-Repository Architecture

A single server manages multiple repositories with per-repo isolation:

| Per-Repository                           | Shared Across Repos            |
| ---------------------------------------- | ------------------------------ |
| Channel(s) (IMAP account, Slack app)     | Thread pool (`max_concurrent`) |
| Authorization (sender list, Slack rules) | Dashboard                      |
| Secrets pool                             | Proxy infrastructure           |
| Storage directory                        |                                |
| Git mirror                               |                                |

Each repository has its own `RepoHandler` with isolated components.

### Configuration

All per-repo configuration lives in the server config
(`~/.config/airut/airut.yaml`), managed by the operator. There is no
`.airut/airut.yaml` repo config file for the gateway.

**Server config** (`~/.config/airut/airut.yaml`) includes per-repo:

- Channel credentials (email: IMAP/SMTP; Slack: bot and app tokens)
- Authorization configuration (email: sender allowlist; Slack: rules)
- Repository URL and storage paths
- Model, effort, resource limits
- Credential pools (secrets, masked_secrets, signing_credentials,
  github_app_credentials) — all auto-injected into the container as environment
  variables by their key name
- Concurrency limits and dashboard settings
- Scheduled tasks (cron expressions, prompts/triggers, delivery targets) — see
  [periodic-tasks.md](periodic-tasks.md)

**Repository-side files** (checked into the target repo under `.airut/`):

- `.airut/network-allowlist.yaml` — network allowlist (read from git mirror at
  task start)
- `.airut/container/Dockerfile` — container base image (read from git mirror at
  task start)

See [spec/repo-config.md](../spec/repo-config.md) for the full schema.

### Scheduled Tasks

In addition to interactive messages from channels, Airut can run tasks on a cron
schedule. The **Scheduler** is a service-level component (separate from channel
adapters) that evaluates cron expressions, dispatches due tasks to the shared
worker pool, and delivers results via email. It reuses the same sandbox pipeline
— container images, mounts, network sandbox, and secrets — as interactive tasks.

There are two modes: **prompt mode** runs Claude with a fixed prompt on every
fire, and **script mode** runs a command first, only invoking Claude when there
is output to analyze or a failure to investigate. Recipients can reply to the
delivery email to continue the conversation through the normal channel flow.

Schedules are defined per-repo in the server config under
`repos.<repo_id>.schedules`. See [periodic-tasks.md](periodic-tasks.md) for the
full user guide and [spec/periodic-tasks.md](../spec/periodic-tasks.md) for the
implementation specification.

## Key Design Decisions

### Channel Interfaces

**Email** provides natural conversation threading, works from any device,
requires no custom client, and handles the asynchronous nature of agent work.
The `[ID:xyz123]` tag in subject lines tracks conversation state.

**Slack** provides a familiar chat interface with Agents & AI Apps mode.
Automatic threading maps cleanly to Airut's conversation model. Socket Mode
requires no inbound endpoints, making it firewall-friendly.

### Container Isolation

Each task runs in a rootless Podman container with:

- Mounted workspace (git checkout)
- Separate Claude session state directory
- Network sandbox via mitmproxy (see [network-sandbox.md](network-sandbox.md))
- Environment-only credentials (no host mounts)

See [execution-sandbox.md](execution-sandbox.md) for details.

### File-Based State

Conversation state is stored as files on disk — no database. Each conversation
has a directory containing workspace, Claude session state, inbox/outbox for
attachments. This keeps the system simple and inspectable.

### Multi-Repository Support

A single server can manage multiple repositories. Each gets its own channel
configuration (email inbox, Slack app, or both), authorization rules, secrets,
and storage. Tasks across repos share a global concurrency limit.

## Limitations

Airut is designed for **small-scale deployments**:

- Single operator managing a few repositories
- Not multi-tenant — all repos share one server
- No web UI for task submission (channel-based only)

**Claude Code only** — no support for other agentic frameworks. The container
runs Claude Code with `--dangerously-skip-permissions` in sandbox mode.

**Git repositories only** — workspaces are git checkouts. Some configuration
(`.airut/` directory) must be checked into the target repository.

## Further Reading

- [security.md](security.md) — Authentication, authorization, credential
  management
- [execution-sandbox.md](execution-sandbox.md) — Container isolation details
- [network-sandbox.md](network-sandbox.md) — Network allowlist and proxy
- [periodic-tasks.md](periodic-tasks.md) — Cron-triggered scheduled tasks
- [deployment.md](deployment.md) — Installation and configuration
- [spec/gateway-architecture.md](../spec/gateway-architecture.md) — Detailed
  implementation spec
