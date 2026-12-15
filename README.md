# bouncer

A self-hosted privacy firewall and data broker for AI agents.

## Why

External AI agents can act on the world, which makes giving them direct OAuth tokens or raw access to private data (email, location, calendar, documents) dangerous: one prompt-injected email can exfiltrate credentials or private records.

`bouncer` sits between untrusted client agents and your private data sources. Client agents ask a question over HTTP (or MCP) and receive only a bounded, redacted answer—never tokens, never raw payloads.

## How it works

Bouncer authenticates each client, checks its permissions and quota, and screens the question. A local reader then answers it from allowlisted read-only connectors: MCP servers or URL-fenced HTTP endpoints. Bouncer screens every retrieved item, verifies quotes, and redacts the reply before a built-in [Cedar](https://www.cedarpolicy.com) policy decides whether the reply goes out or waits for the owner's consent. Bouncer never refuses on its own: when a check fails, the owner decides. You set preferences, permissions, and limits; the stages and their order are fixed.

Every stage fails closed on error or timeout. Audit logs store metadata and counts only—never questions, answers, or source bodies.

> **Early.** Configuration and on-disk formats may still change.

## Quick start

Validate a configuration file, store connector credentials in the encrypted vault, and start the server:

```sh
export BOUNCER_VAULT_KEY="$(bouncer vault keygen)"
bouncer validate-config --config bouncer.yaml
printf '%s' "$NOTES_TOKEN" | bouncer vault set --config bouncer.yaml notes_token
bouncer connector login --config bouncer.yaml docs   # MCP connectors that use OAuth
bouncer serve --config bouncer.yaml
```

Give each client its own `x-api-key`. Use `GET /v1/ask` to discover how to submit a question and check its status, or connect an MCP client to `/mcp`. The configured approver or the CLI can decide held requests:

```sh
bouncer approvals list --config bouncer.yaml
bouncer approvals show --config bouncer.yaml <id>
bouncer approvals approve --config bouncer.yaml <id>
```

## Example configuration

```yaml
listen: 127.0.0.1:8080
database: ./bouncer.db

models:
  local:
    base_url: http://127.0.0.1:11434/v1
    model: qwen3-27b
    timeout_secs: 120
    max_tokens: 4096

agent:
  model: local
  instructions: |
    For scheduling, share availability. Ask before revealing where I'll be.

clients:
  - name: assistant
    api_key_sha256: "<sha256 of the client's API key>"

permissions:
  assistant:
    questions: 20/24h
    more_questions: [5/24h, 20/24h]
    review: flagged

limits:
  answer_chars: 300
  lookups: 12
  answer_time: 5m

vault:
  key_env: BOUNCER_VAULT_KEY

credential_brokers:
  nango:
    type: nango
    base_url: http://127.0.0.1:3003
    secret_key: { vault: nango_secret }

connectors:
  - type: http
    name: notes
    base_url: https://notes.example.com/api
    allowed_paths: [/notes/*, /search]
    auth: { kind: bearer, secret: { vault: notes_token } }
  - type: mcp
    name: docs
    transport:
      kind: http
      url: https://docs.example.com/mcp
      auth: { kind: oauth }
    allowed_tools: [search, read_document]
  - type: mcp
    name: calendar
    transport:
      kind: http
      url: http://127.0.0.1:8931/mcp
      auth:
        kind: bearer
        secret: { broker: { broker: nango, connection: me, integration: google-calendar } }
    allowed_tools: [list_events]

approvals:
  expires: 30m
  decision_key_sha256: "<sha256 of the approver's decision key>"
  via:
    type: webhook
    url: https://approvals.example.com/bouncer
    auth: { kind: bearer, secret: { vault: approvals_token } }

mcp_server:
  allowed_hosts: [localhost, 127.0.0.1, bouncer.example.com]

audit:
  type: sqlite
```

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny --locked check
```
