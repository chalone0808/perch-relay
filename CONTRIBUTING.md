# Contributing

## Commit messages

Prefix every commit with the narrowest owning tag and an imperative subject:

- `[Sync]` — long-poll sync, inbox/outbox cursors, machine state
- `[API]` — HTTP endpoints and protocol messages
- `[Auth]` — pairing, tokens, device identity
- `[Accounts]` — account lifecycle and storage
- `[Push]` — push notifications and the gateway
- `[DB]` — schema and migrations
- `[Ops]` — deployment, systemd units, installer
- `[Relay]` — relay-wide changes that span the above
- `[Docs]`, `[Build]`, `[Meta]` — documentation, build/release, process

Commit tags only — do not create Git tags per commit.
