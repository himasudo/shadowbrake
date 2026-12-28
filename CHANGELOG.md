# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.1] - 2026-12-28

### Added

- Optional `read_state() -> tuple[str | None, str | None]` hook on `KillSwitchBackend` so every replica reports the current kill-switch reason and timestamp.
- `sampling_observed` tally in `burn_in_report()`, plain-text reports, and Markdown reports.

### Changed

- MCP `sampling/createMessage` requests are now audited in all modes (`shadow`, `enforce`, and `live`), not only in `shadow` mode.
- Common non-secret pagination/cursor keys (`page_token`, `next_page_token`, `continuation_token`, `cursor_token`, `sync_token`, etc.) are excluded from `is_sensitive_key()` while their values are still scanned for real secret patterns.

### Fixed

- `deny_args` now traverses custom objects that override `__repr__` (including Pydantic `BaseModel` and `attrs` classes) rather than skipping them.
- `PolicyEngine` no longer holds a process-wide lock across `SpendLedgerBackend` calls; per-run spend uses per-run locking with rollback on daily rejection or backend failure.
- `KillSwitch` clears stale cached backend reasons when a custom backend becomes inactive.
- MCP server JSON-RPC batch arrays now audit pending tool responses and reassemble client batches instead of only filtering `sampling/createMessage`.

## [0.3.0] - 2026-12-28

### Breaking

- `@harness.tool()` now defaults to `mode="write"` instead of `mode="read"`. Add `mode="read"` to side-effect-free tools.
- `query_` and `fetch_` were removed from the MCP `READ_PREFIXES`. Tools such as `query_db` and `fetch_url` are now treated as writes unless listed in `read_tools`.
- `allow_args` now blocks a call that omits an allowlisted argument.
- `live` mode now bypasses the `on_write_attempt` approval hook. Use `enforce` for gated writes.
- `block_pii=True` now also blocks non-empty values under sensitive key names and inline `key=value` secrets.

### Added

- `Harness.run()` sync and async context manager for isolated per-request run state.
- Dynamic `cost_usd` callables on `@harness.tool` and `ToolPolicy`.
- `async def` validators and `on_write_attempt` hooks on async tools.
- Pluggable storage protocols `KillSwitchBackend`, `SpendLedgerBackend`, and `AuditSink`, with `FileKillSwitchBackend`, `FileSpendLedgerBackend`, and `FileAuditSink`.
- `kill_switch_backend`, `spend_ledger`, and `audit_sink` arguments on `Harness`.
- JSON-RPC 2.0 batch support in the MCP proxy.
- Inspection of server-to-client `sampling/createMessage` requests in the MCP proxy.
- `find_sensitive()` and `is_credit_card()` in `shadowbrake.redaction`.

### Changed

- `shadow`, `enforce`, and `live` are now distinct rollout stages.
- `deny_args` inspects nested dicts, lists, tuples, dataclasses, and objects.
- Allowlist and denylist matching no longer treats booleans as numbers.
- Credit card detection requires a known network prefix and a valid length as well as a Luhn checksum.
- Async tools run kill-switch, audit, and ledger I/O in a worker thread.
- The refund demo charges the actual refund amount.

### Fixed

- The MCP proxy now checks that the audit log is writable before reserving spend.
- Per-run counters and `run_id` no longer have to be shared between concurrent requests.

## [0.2.0] - 2026-12-28

### Added

- `shadow_result` on `@harness.tool` for static or computed stubs in shadow mode.
- `Policy.from_json_file()`, `PolicyEngine.from_dict()`, and `shadowbrake mcp-wrap --policy` for JSON policy files.
- `blocked_patterns` on `PolicyEngine`.
- `shadowbrake report --format text|json|markdown` and a per-tool breakdown in burn-in reports.
- `Harness.mode_override()`, `Harness.shadow_mode()`, and `Harness.effective_mode` for context-local modes.
- Public `redact()` helper and streaming `iter_records()`.
- Per-tool MCP costs and shadow results from policy files.

### Changed

- Audit logs redact PII and secrets on every call by default. Opt out with `redact_audit=False`.
- Redaction covers sensitive field names, JWTs, Stripe, GitHub, Slack, and Google tokens, and full private-key blocks.
- Card detection requires a valid Luhn checksum.
- A corrupt daily ledger now blocks spending instead of being replaced.
- Unrecognised `SHADOWBRAKE_KILL` values trip the kill switch.
- A daily spend ceiling without a ledger path is tracked in memory.
- Static shadow stubs are deep-copied per call. `dry_run_return` is a deprecated alias of `shadow_result`.
- The MCP proxy exits with code 1 after an audit failure.

### Fixed

- Deterministic, cycle-safe serialization of arbitrary Python arguments for fingerprints and audit records.
- Daily spend is serialized across processes.
- `@classmethod`, `@staticmethod`, `functools.partial`, async callable objects, and generators work with `@harness.tool`.
- Cancelled async calls are recorded in the audit log.
- The MCP proxy shuts down its server on SIGTERM and exits when the server dies.
- The MCP proxy no longer forwards calls when the audit log is already corrupt.
- The MCP proxy enforces spend ceilings.
- `status`, `inspect`, and `report` stream the audit log.
- Kill-switch inspection no longer hangs on non-regular files.

## [0.1.1] - 2026-12-28

### Added

- `ConfigurationError` and `AuditLogError` exceptions.
- `--json` output for `shadowbrake kill` and `shadowbrake resume`, and a `--version` flag.
- Audit records with outcome `error` when a tool raises.
- Redaction of blocked PII and secrets in the audit log.

### Changed

- Spend is reserved atomically before a tool runs, so concurrent calls cannot exceed a ceiling.
- Retry-loop detection treats positional and keyword forms of the same call as identical.
- The approval hook runs only when every other policy has passed.
- A persisted kill-switch trip can be cleared by `shadowbrake resume` from another process.
- The MCP proxy answers malformed JSON-RPC with an error and keeps running.
- `shadowbrake status` exits with code 1 when the audit hash chain is invalid.

### Fixed

- Audit hashing now round-trips non-string keys and other non-JSON values.
- Audit appends are serialized across instances and processes.
- Kill-switch and daily-ledger files are written atomically.
- Burn-in reports no longer crash on corrupt logs.

## [0.1.0] - 2026-12-28

Initial release.

- Shadow, enforce, and live modes for sync and async Python tools.
- Deterministic policies: per-tool call caps, identical-argument retry-loop detection, per-run and daily USD spend ceilings, argument allow/deny lists, custom validators, and PII/secret blocking.
- Human approval hook (`on_write_attempt`).
- Kill switch via state file, `SHADOWBRAKE_KILL=1`, or in-process trip.
- Append-only JSONL audit log with SHA-256 hash chaining and a shadow burn-in report.
- Stdio MCP proxy that classifies tools and intercepts writes in shadow mode.
- CLI: `status`, `kill`, `resume`, `inspect`, `report`, `mcp-wrap`.

[Unreleased]: https://github.com/braggsystems/shadowbrake/commits/main
[0.3.1]: https://github.com/braggsystems/shadowbrake/releases/tag/v0.3.1
[0.3.0]: https://github.com/braggsystems/shadowbrake/releases/tag/v0.3.0
[0.2.0]: https://github.com/braggsystems/shadowbrake/commits/main
[0.1.1]: https://github.com/braggsystems/shadowbrake/commits/main
[0.1.0]: https://github.com/braggsystems/shadowbrake/commit/4b6e0ff
