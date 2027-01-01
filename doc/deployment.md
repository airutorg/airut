# Deployment

This guide covers deploying Airut on a fresh Linux VM. The service runs as a
regular user (not root) using systemd user services and rootless Podman.

<!-- mdformat-toc start --slug=github --no-anchors --maxlevel=6 --minlevel=2 -->

- [Prerequisites](#prerequisites)
- [Installation Steps](#installation-steps)
  - [1. Install System Dependencies](#1-install-system-dependencies)
  - [2. Install uv](#2-install-uv)
  - [3. Install Airut](#3-install-airut)
  - [4. Configure Git Credentials](#4-configure-git-credentials)
    - [GitHub App (Recommended)](#github-app-recommended)
    - [Alternative: Dedicated Machine User with Classic PAT](#alternative-dedicated-machine-user-with-classic-pat)
  - [5. Enable Linger](#5-enable-linger)
  - [6. Configure Airut (Optional Before Install)](#6-configure-airut-optional-before-install)
  - [7. Validate Configuration](#7-validate-configuration)
  - [8. Install Services](#8-install-services)
  - [9. Verify and Configure](#9-verify-and-configure)
- [Configuration](#configuration)
  - [Custom Paths](#custom-paths)
  - [Server Config (`~/.config/airut/airut.yaml`)](#server-config-configairutairutyaml)
  - [Secrets](#secrets)
  - [Masked Secrets](#masked-secrets)
  - [Signing Credentials (AWS)](#signing-credentials-aws)
  - [GitHub App Credentials](#github-app-credentials)
- [Channel Setup](#channel-setup)
  - [Email](#email)
  - [Slack](#slack)
- [Service Management](#service-management)
  - [Commands](#commands)
  - [Updating](#updating)
- [Dashboard](#dashboard)
  - [Exposing Externally](#exposing-externally)
- [Troubleshooting](#troubleshooting)
  - [Service Won't Start](#service-wont-start)
  - [Git Mirror Failures](#git-mirror-failures)
  - [Container Build Failures](#container-build-failures)
  - [Network Sandbox Issues](#network-sandbox-issues)
  - [Linger Not Enabled](#linger-not-enabled)
- [Emergency Recovery (Break Glass)](#emergency-recovery-break-glass)
  - [Common Recovery Scenarios](#common-recovery-scenarios)
  - [Prevention](#prevention)
- [Storage Cleanup](#storage-cleanup)
- [Upgrading](#upgrading)

<!-- mdformat-toc end -->

## Prerequisites

- **Linux** (dedicated VM recommended, Debian 13 tested)
- **[uv](https://docs.astral.sh/uv/)**, **Git**, and **Podman** (rootless)
- **At least one channel** per repository:
  - **Email**: Dedicated email account with IMAP/SMTP access — one per
    repository (see [email-setup.md](email-setup.md))
  - **Slack**: Slack workspace with app installation permissions (see
    [slack-setup.md](slack-setup.md))
- **Git credentials** for fetching configured repositories (see below)

## Installation Steps

### 1. Install System Dependencies

```bash
# Debian
sudo apt update
sudo apt install -y podman git curl
```

### 2. Install uv

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
source ~/.bashrc  # or restart shell
```

### 3. Install Airut

```bash
uv tool install airut
```

This installs the latest release from PyPI to `~/.local/bin/airut`. The package
also provides the `airut-sandbox` CLI for running commands in the sandbox from
CI pipelines (see [ci-sandbox.md](ci-sandbox.md)).

To install from the main branch (latest development version):

```bash
uv tool install airut --from git+https://github.com/airutorg/airut.git
```

For development, you can also run from a local clone using `uv run airut`.

### 4. Configure Git Credentials

The Airut server fetches from configured repositories to maintain git mirrors.
The user running the service must have git credentials that allow fetching from
all configured repos.

**Important:** The `GH_TOKEN` and other secrets in `~/.config/airut/airut.yaml`
are only passed to containers — they don't affect the server's git operations.

For GitHub repositories, the recommended approach is to install
[GitHub CLI](https://cli.github.com/) (`gh`) and authenticate:

```bash
gh auth login
```

This stores credentials that `git` will use via the credential helper. Verify
access:

```bash
git ls-remote https://github.com/your-org/your-repo.git
```

For private repositories, ensure the authenticated account has read access to
all repos configured in `~/.config/airut/airut.yaml`.

#### GitHub App (Recommended)

A GitHub App provides the agent with a dedicated bot identity, short-lived
tokens, and fine-grained permissions -- without consuming an organization seat.
This is the recommended approach for new deployments.

See [github-app-setup.md](github-app-setup.md) for the full step-by-step guide
covering app creation, permissions, private key generation, installation, and
Airut configuration.

**Key advantages over a classic PAT:**

- Short-lived tokens (1 hour, auto-rotated by proxy) instead of long-lived PATs
- Cannot create repositories (eliminates a data exfiltration vector)
- GraphQL repository scoping blocks mutations on out-of-scope public
  repositories (classic PATs have no such protection)
- Granular permissions (e.g., `Contents` without `Workflows`)
- No dedicated user account needed (no seat consumed)

#### Alternative: Dedicated Machine User with Classic PAT

If you cannot create a GitHub App (e.g., insufficient org permissions), create a
dedicated machine user account (e.g., `your-org-airut-bot`) with a classic PAT.

**Setup:**

1. Create a new GitHub account for the agent
2. Grant the account **collaborator access** to only the repositories the agent
   will operate on (write access for pushing branches and creating PRs)
3. Generate a **classic personal access token** for this account:
   - Grant the **`repo`** scope. For organization-owned repositories, also grant
     **`read:org`** — without it, `gh pr edit` and other GraphQL-based
     operations fail because the GitHub API requires organization read access to
     resolve org context. **Do not enable the `workflow` scope** — omitting it
     prevents the agent from modifying `.github/workflows/` files, blocking a
     [sandbox escape vector](security.md#github-actions-workflow-escape).
     Existing classic PATs may have `workflow` enabled by default — audit at
     GitHub → Settings → Developer settings → Personal access tokens. On
     Teams/Enterprise plans, a
     [push ruleset](ci-sandbox.md#1-protecting-workflow-files) can additionally
     block workflow file changes.
   - **Why not fine-grained PATs?** Fine-grained PATs can only access
     repositories owned by the token's account. Since the dedicated bot account
     is a **collaborator** on target repositories (not the owner), fine-grained
     PATs cannot be used to grant access to those repositories.
4. Use this token as the `GH_TOKEN` in your server configuration (as a
   [masked secret](network-sandbox.md#masked-secrets-token-replacement) to
   prevent exfiltration)

**Limitation:** Classic PATs provide no protection against data exfiltration via
public repositories. The agent could create public repositories and leak
information through names or descriptions. More broadly, a PAT can perform
GraphQL mutations (e.g., `createIssue`, `addComment`) on **any accessible public
repository** — the proxy performs simple string replacement without inspecting
request bodies, so there is no mechanism to restrict which repositories the
agent targets. GitHub Apps eliminate both risks: no repository creation without
explicit permission, and proxy-level
[GraphQL repository scoping](network-sandbox.md#graphql-repository-scoping)
blocks mutations targeting out-of-scope repositories.

The server's own git credentials (for fetching mirrors) can use a separate
account or the same bot account with read access.

**For Gerrit repositories**, use HTTP credentials with the git credential store
instead of `gh`:

```bash
git config --global credential.helper store

# Clone once to store credentials (can be removed afterward)
git clone https://gerrit.example.com/a/my-project
```

When prompted, enter your Gerrit username and HTTP password (generated under
Settings → HTTP Credentials in the Gerrit web UI). Verify access:

```bash
git ls-remote https://gerrit.example.com/a/my-project
```

See
[repo-onboarding.md](repo-onboarding.md#alternative-gerrit-based-repositories)
for the full Gerrit setup including container credential helpers and masked
secrets configuration.

### 5. Enable Linger

Systemd user services require linger to run without an active login session:

```bash
sudo loginctl enable-linger $USER
```

### 6. Configure Airut (Optional Before Install)

Configuration is optional at this stage. If no config file exists, Airut starts
with defaults (dashboard enabled, no repos). After installing the service (step
8), you can configure everything via the web config editor (step 9) — which is
the recommended approach.

If you prefer to configure before starting the service, you can edit
`~/.config/airut/airut.yaml` directly. To create an initial template:

```bash
airut init  # optional — creates a stub config at ~/.config/airut/airut.yaml
```

For all available options, see the
[documented example](https://github.com/airutorg/airut/blob/main/config/airut.example.yaml).

Secrets can be specified inline or loaded from environment variables using
`!env` tags:

```yaml
repos:
  my-project:
    repo_url: https://github.com/your-org/repo.git
    secrets:
      ANTHROPIC_API_KEY: !env ANTHROPIC_API_KEY
    email:
      account:
        password: !env EMAIL_PASSWORD
```

When using environment variables, set them in `~/.config/airut/.env` (next to
`airut.yaml`), which is automatically loaded by the service:

```bash
cat > ~/.config/airut/.env << 'EOF'
ANTHROPIC_API_KEY=sk-ant-...
GH_TOKEN=ghp_your-github-token
EMAIL_PASSWORD=your-email-password   # If using email channel
SLACK_BOT_TOKEN=xoxb-...            # If using Slack channel
SLACK_APP_TOKEN=xapp-...
EOF
chmod 600 ~/.config/airut/.env
```

When running `airut` interactively, a `.env` file in the current working
directory is also loaded (after the one next to `airut.yaml`). Variables already
set by that `.env` are not overwritten.

See [Configuration](#configuration) for the full YAML schema reference.

**Important:** The target repository must also be configured for Airut. See
[repo-onboarding.md](repo-onboarding.md) for setting up the `.airut/` directory,
`CLAUDE.md`, and the message-to-PR workflow in the target repo.

### 7. Validate Configuration

```bash
airut check
```

This verifies the config file can be parsed, that required system dependencies
(git, podman) are installed and meet minimum version requirements, and reports
the config schema version status (e.g., "up to date (v5)" or "migration pending
(v4 → v5)").

To validate a generated config where its secrets are not available (e.g. as a
Nix build step), use `airut check --offline --config PATH`: it checks the config
alone, without reading `!env`/`!file` values or touching the system. See
[cli.md](../spec/cli.md#check).

### 8. Install Services

```bash
airut install-service
```

This installs and starts `airut.service` — the gateway service.

### 9. Verify and Configure

```bash
# Check service status
systemctl --user status airut

# View logs
journalctl --user -u airut -f
```

Open `http://localhost:5200` to access the dashboard. Click **Configure** in the
top bar to open the config editor.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://screenshots.airut.org/config-global-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="https://screenshots.airut.org/config-global-light.png">
    <img src="https://screenshots.airut.org/config-global-light.png" alt="Config editor — global settings" width="640">
  </picture>
</p>

The config editor lets you add repositories, set up email and Slack channels,
manage credentials, and adjust resource limits. Changes are saved to
`~/.config/airut/airut.yaml` and reloaded automatically.

Each field supports multiple source types — enter values directly (literal), or
reference environment variables (`!env`) and shared variables (`!var`) using the
source selector on each field. This is especially useful for secrets: set them
in `~/.config/airut/.env` and reference them with the Environment source type.

Click **Review & Save** to preview a diff of your changes before applying.

## Configuration

All settings described below can be managed via the [config editor](#dashboard)
in the web dashboard. The YAML field paths shown here (e.g.,
`repos.<repo>.email.imap.server`) correspond to the field labels in the editor.
This section serves as a reference for the full schema.

### Custom Paths

The defaults suit a single-user install. To put files elsewhere (for example
when the config is managed declaratively):

- **Config file** — `--config PATH` on `init`, `check`, `migrate`, `update` and
  `run-gateway`, or `AIRUT_CONFIG`. The `.env` file is read from the same
  directory. For the installed service, set `Environment=AIRUT_CONFIG=...` in a
  drop-in (`systemctl --user edit airut`).
- **State** (git mirrors, conversations, cached Claude binaries) —
  `AIRUT_STATE_DIR`, or systemd's `StateDirectory=` (honored via
  `$STATE_DIRECTORY`). Defaults to `~/.local/state/airut/`.

Set these in the process environment (the service unit or your shell), not in
`.env`, which is only read once the config file has been found. Export the same
values in the shell you run `airut check` and `airut update` from: otherwise
they inspect the default config and state, and `update` runs its readiness check
against the wrong file. The same goes for variables in `!file` paths (e.g.
`$CREDENTIALS_DIRECTORY`), and the files must be readable by that user. The
network sandbox's CA certificate stays in `~/.airut-mitmproxy/`, so the service
user needs a writable home.

See [cli.md](../spec/cli.md#configuration-paths) for the precedence rules.

When the config is managed elsewhere (e.g. generated by Nix), the dashboard
config editor becomes a read-only viewer: automatically when the config file is
a symlink or not writable, or explicitly with
`airut run-gateway --read-only-config`. Pass the flag rather than rely on
detection where the file may be writable after all (root can write to the Nix
store outside NixOS). For the installed user service that means overriding
`ExecStart` in a drop-in.

### Server Config (`~/.config/airut/airut.yaml`)

The server config uses a **multi-repo structure** where each repository is
configured under the `repos:` mapping. This is the only supported format — there
is no "flat" single-repo configuration.

```yaml
execution:
  max_concurrent: 3          # Parallel task limit
  shutdown_timeout: 60       # Graceful shutdown wait (< unit TimeoutStopSec=300)
  conversation_max_age_days: 7

dashboard:
  enabled: true
  host: 127.0.0.1            # Localhost only
  port: 5200
  base_url: dashboard.example.com  # For email links

repos:
  my-project:
    # Container resource limits (all optional)
    resource_limits:
      timeout: 7200       # Max execution time in seconds
      memory: "8g"        # Memory limit (e.g. "2g", "512m")
      cpus: 4             # CPU core limit (supports fractional)
      pids_limit: 1024    # Max processes (fork bomb protection)
    # Tip: Use vars: to share settings between repos (see airut.example.yaml)

    # Channel configuration (at least one required)
    email:
      account:
        username: airut
        password: !env EMAIL_PASSWORD
        from: "Airut <airut@example.com>"
      imap:
        server: mail.example.com
        port: 993
        poll_interval: 30
        use_idle: true
        idle_reconnect_interval: 1740
      smtp:
        server: mail.example.com
        port: 587
      auth:
        authorized_senders:
          - you@example.com
        trusted_authserv_id: mail.example.com

    slack:
      bot_token: !env SLACK_BOT_TOKEN
      app_token: !env SLACK_APP_TOKEN
      authorized:
        - workspace_members: true

    repo_url: https://github.com/your-org/repo.git

    secrets:
      ANTHROPIC_API_KEY: !env ANTHROPIC_API_KEY
    # For GitHub tokens, prefer github_app_credentials or masked_secrets
    # over plain secrets — see Masked Secrets / GitHub App Credentials below.
```

### Secrets

Secrets can be specified inline in `~/.config/airut/airut.yaml` or loaded from
environment variables using `!env` tags. If using environment variables, set
them in `~/.config/airut/.env` — automatically loaded by the service.

Example `~/.config/airut/.env` file:

```bash
ANTHROPIC_API_KEY=sk-ant-...
GH_TOKEN=ghp_...
EMAIL_PASSWORD=your-password       # If using email channel
SLACK_BOT_TOKEN=xoxb-...          # If using Slack channel
SLACK_APP_TOKEN=xapp-...
```

Keep `.env` secure (`chmod 600`). The file should never be committed to version
control.

The service also loads `.env` from the current working directory (if present),
so you can provide per-invocation overrides when running interactively.

Secrets delivered as files (agenix, sops-nix, systemd `LoadCredential=`) can be
read with `!file`, which keeps them out of the service's environment. The path
expands `~` and environment variables, and trailing newlines are dropped:

```yaml
repos:
  my-project:
    secrets:
      GH_TOKEN: !file /run/agenix/gh-token
    slack:
      bot_token: !file $CREDENTIALS_DIRECTORY/slack-bot-token
```

The file is re-read on every config reload; send `SIGHUP` after rotating it. A
missing file counts as unset, like an unset `!env` variable. `airut check` warns
about secrets that end up in the world-readable Nix store, whether written into
a store config or referenced with `!file` from the store.

When the config is generated by a tool that cannot write YAML tags (JSON, Nix's
`pkgs.formats.yaml`), write `{"!env": "NAME"}`, `{"!var": "name"}` or
`{"!file": "/path"}` instead of the tag. The config file may be plain JSON. See
[declarative-config.md](../spec/declarative-config.md#tag-free-spellings).

### Masked Secrets

For credentials that should only be usable with specific services, use
`masked_secrets` instead of plain `secrets`. The container receives a surrogate
token; the proxy swaps it for the real value only when the request host matches
the scopes.

```yaml
repos:
  my-project:
    secrets:
      ANTHROPIC_API_KEY: !env ANTHROPIC_API_KEY  # Plain (body tokens)

    masked_secrets:
      GH_TOKEN:
        value: !env GH_TOKEN
        scopes:
          - "github.com"
          - "api.github.com"
          - "*.githubusercontent.com"
        headers:
          - "Authorization"
```

Real credentials never enter the container. See
[network-sandbox.md](network-sandbox.md#masked-secrets-token-replacement) for
the security model and [spec/masked-secrets.md](../spec/masked-secrets.md) for
the full specification.

### Signing Credentials (AWS)

For AWS credentials (or any S3-compatible API), use `signing_credentials`
instead of plain `secrets`. The container receives surrogate credentials; the
proxy re-signs requests with the real credentials when the host matches scopes.

```yaml
repos:
  my-project:
    secrets:
      ANTHROPIC_API_KEY: !env ANTHROPIC_API_KEY  # Plain (not AWS)

    signing_credentials:
      AWS_PROD:
        type: aws-sigv4
        access_key_id:
          name: AWS_ACCESS_KEY_ID
          value: !env AWS_ACCESS_KEY_ID
        secret_access_key:
          name: AWS_SECRET_ACCESS_KEY
          value: !env AWS_SECRET_ACCESS_KEY
        session_token:                           # optional
          name: AWS_SESSION_TOKEN
          value: !env AWS_SESSION_TOKEN
        scopes:
          - "*.amazonaws.com"
```

Credential keys (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
`AWS_SESSION_TOKEN`) are auto-injected into the container as environment
variables. The container receives surrogate values; the proxy re-signs requests
with the real credentials when the host matches scopes. See
[network-sandbox.md](network-sandbox.md#signing-credentials-aws-sigv4-re-signing)
for an overview and
[spec/aws-sigv4-resigning.md](../spec/aws-sigv4-resigning.md) for the full
specification.

### GitHub App Credentials

For GitHub API access, `github_app_credentials` is the recommended alternative
to `masked_secrets`. The proxy manages the full token lifecycle — generating
short-lived installation tokens from a GitHub App private key, rotating them
automatically, and replacing the container's surrogate token transparently.

```yaml
repos:
  my-project:
    secrets:
      ANTHROPIC_API_KEY: !env ANTHROPIC_API_KEY  # Plain (body tokens)

    github_app_credentials:
      GH_TOKEN:
        app_id: !env GH_APP_ID
        private_key: !env GH_APP_PRIVATE_KEY
        scopes:
          - "github.com"
          - "api.github.com"
          - "*.githubusercontent.com"
```

Real credentials never enter the container — installation tokens are short-lived
(1 hour) and auto-rotated. See [github-app-setup.md](github-app-setup.md) for
the full setup guide and
[network-sandbox.md](network-sandbox.md#github-app-credentials-proxy-managed-token-rotation)
for the security model.

## Channel Setup

Each repository needs at least one channel configured. Both can run
simultaneously for the same repo — include both `email:` and `slack:` blocks to
enable dual-channel operation.

### Email

Email uses IMAP/SMTP with DMARC- and DKIM-based sender verification. Each
repository requires a dedicated email account (Airut deletes messages after
processing).

See [email-setup.md](email-setup.md) for the complete setup guide covering
provider selection, DMARC configuration, authorization, and troubleshooting.

**Quick reference** — add the `email:` block to your server config:

```yaml
repos:
  my-project:
    email:
      account:
        username: airut
        password: !env EMAIL_PASSWORD
        from: "Airut <airut@example.com>"
      imap:
        server: mail.example.com
      smtp:
        server: mail.example.com
      auth:
        authorized_senders:
          - you@example.com
        trusted_authserv_id: mail.example.com

    repo_url: https://github.com/your-org/repo.git
```

For Microsoft 365 with OAuth2, see [m365-oauth2.md](m365-oauth2.md).

### Slack

Slack uses Socket Mode (outbound WebSocket) — no inbound endpoints, public DNS,
or TLS certificates needed. Each repository gets its own Slack app.

See [slack-setup.md](slack-setup.md) for the complete setup guide covering app
creation, token generation, authorization rules, and troubleshooting.

**Quick reference** — add the `slack:` block to your server config:

```yaml
repos:
  my-project:
    slack:
      bot_token: !env SLACK_BOT_TOKEN
      app_token: !env SLACK_APP_TOKEN
      authorized:
        - workspace_members: true

    repo_url: https://github.com/your-org/repo.git
```

## Service Management

### Commands

```bash
# View status
systemctl --user status airut

# View logs (follow)
journalctl --user -u airut -f

# Restart service
systemctl --user restart airut

# Stop service
systemctl --user stop airut

# Uninstall all services
airut uninstall-service
```

Stopping gives running tasks `execution.shutdown_timeout` seconds to finish.
Users whose tasks are cut off, by a restart or by a crash, get a message once
Airut is running again, and can reply to continue. Messages that were still
waiting in the queue are answered with a request to send them again.

### Updating

Use the built-in update command to upgrade airut. It handles stopping the
service, applying the upgrade, and restarting the service automatically:

```bash
airut update
```

With a Nix install, your Nix configuration provides updates and the service:
`airut update`, `airut install-service` and `airut uninstall-service` refuse to
run (exit 1).

If already up to date, the command exits without touching the service. When an
upgrade is applied and the systemd service is installed, `airut update` will:

1. Run `uv tool upgrade airut`
2. Stop and uninstall the service
3. Reinstall and start the service using the updated binary

If the service is not installed, only the upgrade step is performed. See
[spec/cli.md](../spec/cli.md) for the full update workflow including task
blocking (`--wait`, `--force`).

The update channel is determined by how the tool was originally installed:

- **Release channel**: `uv tool install airut` — installs from PyPI (tagged
  releases only).
- **Dev channel**:
  `uv tool install airut --from git+https://github.com/airutorg/airut.git` —
  tracks the main branch.

## Dashboard

The dashboard at `http://localhost:5200` provides:

- **Task monitoring** — view running, queued, and completed tasks with live
  status updates
- **Config editor** — add repositories, configure channels and credentials, and
  adjust server settings from the browser (click **Configure** in the top bar)

### Exposing Externally

For external access, consider:

- **Cloudflare Tunnel** or **Tailscale Funnel** — Zero-config secure tunnels
  without exposing ports
- **Caddy** or **nginx** — Self-hosted reverse proxy with TLS termination

Whichever method you use, add authentication to protect the dashboard.

Set `dashboard.base_url` in config to enable task links in acknowledgment
messages.

## Troubleshooting

### Service Won't Start

```bash
# Check for configuration errors
journalctl --user -u airut -n 50

# Common issues:
# - Missing ~/.config/airut/.env or secrets
# - Invalid YAML in ~/.config/airut/airut.yaml
# - Podman not installed or not rootless
```

### Git Mirror Failures

```bash
# Symptom: "Authentication failed" or "Repository not found" in logs
# The server user needs git credentials to fetch from configured repos

# Verify credentials work
git ls-remote https://github.com/your-org/your-repo.git

# Re-authenticate if needed
gh auth login
```

The `GH_TOKEN` in config only affects containers, not the server's git
operations.

### Container Build Failures

```bash
# Check Podman works
podman run --rm hello-world

# View build logs in service output
journalctl --user -u airut | grep -i build
```

### Network Sandbox Issues

```bash
# Check egress network exists
podman network ls | grep airut

# View proxy logs (during task execution)
podman logs airut-proxy-<task-id>
```

### Linger Not Enabled

```bash
# Symptom: Services stop when you log out
# Fix:
sudo loginctl enable-linger $USER
```

## Emergency Recovery (Break Glass)

If the agent gets into a broken state that prevents channel-driven recovery
(e.g., corrupted configuration, broken allowlist, expired tokens), you'll need
to intervene manually via SSH.

### Common Recovery Scenarios

**Network allowlist blocks recovery:**

If the agent accidentally committed a broken `.airut/network-allowlist.yaml`
that prevents GitHub access:

```bash
# SSH into the server
ssh your-server

# Navigate to the git mirror for the affected repo
cd ~/.local/state/airut/my-project/git-mirror

# Reset to a known-good state (find the commit hash)
git fetch origin
git log --oneline origin/main  # Find last good commit
git reset --hard <good-commit-hash>

# Or fix the file directly and push from your local machine
```

**Service stuck or unresponsive:**

```bash
# Check service status
systemctl --user status airut
journalctl --user -u airut -n 100

# Restart service
systemctl --user restart airut

# If stuck on a specific task, check running containers
podman ps
podman kill <container-id>
```

**Corrupted session state:**

```bash
# List conversations for a repo
ls ~/.local/state/airut/my-project/conversations/

# Remove a specific corrupted session
rm -rf ~/.local/state/airut/my-project/conversations/<session-id>

# Or remove all conversations (forces fresh starts)
rm -rf ~/.local/state/airut/my-project/conversations/
```

**Token expired or credentials invalid:**

Update credentials via the config editor at `http://localhost:5200` →
**Configure**, or edit the files directly:

```bash
# Update credentials in .env
nano ~/.config/airut/.env

# Or update config directly
nano ~/.config/airut/airut.yaml

# Changes to airut.yaml are picked up via live config reload.
# For .env changes, restart the service:
systemctl --user restart airut
```

### Prevention

- Keep the network allowlist conservative — don't remove `github.com` or
  `api.github.com`
- Test configuration changes locally before deploying
- Monitor the dashboard and service logs for early warning signs

## Storage Cleanup

Sessions and container images are garbage-collected automatically every 24 hours
(first pass runs 60 seconds after startup). Image pruning is controlled by
`execution.image_prune` (default `true`).

You can also clean up manually:

```bash
# View storage usage
du -sh ~/.local/state/airut/*/conversations/

# Prune old Podman images
podman image prune -a
```

## Upgrading

```bash
airut update
```

After upgrading, if `airut check` reports a pending config schema migration,
run:

```bash
airut migrate
```

This applies pending schema migrations to `~/.config/airut/airut.yaml`
atomically, preserving `!env`, `!var` and `!file` tags (tag-free spellings are
written back as tags). Migrations are also auto-applied when the config is
loaded, so running `airut migrate` explicitly is optional but recommended to
keep the file in sync with the current schema.

To switch channels, reinstall the tool with `--force`:

```bash
# Switch to release channel (PyPI)
uv tool install airut --force

# Switch to dev channel (main branch)
uv tool install airut --force --from git+https://github.com/airutorg/airut.git
```
