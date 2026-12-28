# Shadowbrake

[![CI](https://github.com/braggsystems/shadowbrake/actions/workflows/ci.yml/badge.svg)](https://github.com/braggsystems/shadowbrake/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)

Showcase: [braggsystems.github.io/shadowbrake](https://braggsystems.github.io/shadowbrake/) · Built by [Bragg Systems](https://braggsystems.com)

**Run AI agents in shadow mode. Intercept writes before they touch production. Stop a runaway agent with a kill switch.**

Shadowbrake is a zero-dependency Python harness for teams putting operational agents into production. Reads go through. Writes can be held back, checked against deterministic policies, logged in a tamper-evident audit trail, and killed globally.

## Installation

```bash
pip install git+https://github.com/braggsystems/shadowbrake.git
```

Requires Python 3.10 or newer. There are no runtime dependencies.

## 30-second quickstart

```python
from typing import Any

from shadowbrake import Harness, PolicyEngine, ShadowResult

harness = Harness(
    mode="shadow",  # "shadow" | "enforce" | "live"
    policy=PolicyEngine(
        max_identical_repeats=2,  # stop retry loops
        spend_ceiling_usd=100.00,  # hard cap per run
        block_pii=True,
    ),
)


@harness.tool(mode="read")
def lookup_order(order_id: str) -> dict[str, Any]:
    return {"order_id": order_id, "status": "delivered"}


@harness.tool(mode="write", cost_usd=lambda order_id, amount_usd: amount_usd)
def issue_refund(order_id: str, amount_usd: float) -> dict[str, Any]:
    # This body does not run while mode="shadow".
    return {"refunded": True, "order_id": order_id, "amount_usd": amount_usd}


print(lookup_order("ord_1042"))
result: object = issue_refund("ord_1042", 48.00)
assert isinstance(result, ShadowResult)
print(result.diff_preview)
```

Shadow-mode output looks like this:

```text
{'order_id': 'ord_1042', 'status': 'delivered'}
{'action': 'issue_refund', 'arguments': {'order_id': 'ord_1042', 'amount_usd': 48.0}, 'effect': 'would mutate external state', 'applied': False}
```

## Architecture

```mermaid
flowchart LR
    Agent["AI agent"] --> Decorator["@harness.tool"]
    Client["MCP client"] --> Proxy["shadowbrake mcp-wrap"]

    subgraph Shadowbrake
        Decorator --> Kill{"Kill switch"}
        Proxy --> Kill
        Kill -->|off| Policy{"Policy engine"}
        Policy -->|allowed| Mode{"Mode"}
    end

    Kill -->|active| Blocked["Blocked"]
    Policy -->|violation| Blocked
    Mode -->|read| Tools["Tools / MCP server"]
    Mode -->|write in shadow| Shadow["ShadowResult<br/>no side effects"]
    Mode -->|write in enforce, after approval| Tools
    Mode -->|write in live| Tools
    Tools --> Systems["Payments, CRM, email, databases"]

    Blocked -.-> Audit[("Hash-chained audit log")]
    Shadow -.-> Audit
    Mode -.-> Audit
```

## Modes: shadow → enforce → live

Roll an agent out in three stages.

| Stage | Read tools | Write tools |
| --- | --- | --- |
| 1. `shadow` | Execute under policy | Intercepted before the function body. Returns a `ShadowResult`, or your `shadow_result` stub. Real state is not changed. Policy is still evaluated so burn-in shows what would have been blocked. |
| 2. `enforce` | Execute under policy | Gated production. Execute only after every policy check passes **and** the `on_write_attempt` approval hook approves. Otherwise raises `PolicyViolationError` or `KillSwitchActiveError`. |
| 3. `live` | Execute under policy | Autonomous production. The kill switch, spend ceilings, retry-loop caps, argument and PII guards, validators, and audit logging stay on. Only the interactive `on_write_attempt` approval hook is bypassed. |

`@harness.tool()` defaults to `mode="write"`, so a tool you forget to label is treated as side-effecting. Mark side-effect-free tools explicitly with `mode="read"`.

Sync and async functions, generators, bound methods, `@classmethod`, `@staticmethod`, `functools.partial`, and callable objects are all supported. Decorated tools keep their original signature for type checkers.

### Dynamic cost

`cost_usd` takes a fixed amount or a callable that computes the cost of each call from the tool's arguments. The callable can name just the arguments it needs. If it raises or returns a negative, NaN, or infinite value, the call is blocked.

```python
@harness.tool(mode="write", cost_usd=lambda order_id, amount_usd: amount_usd)
def issue_refund(order_id: str, amount_usd: float) -> dict[str, Any]:
    return payments.refund(order_id, amount_usd)
```

Spend is reserved before the tool runs and is not refunded if the tool later fails.

### Realistic shadow results

Pass `shadow_result` so a multi-step agent can keep going through a full trajectory during burn-in. A static value is deep-copied for each call. A callable is invoked with the same arguments the tool received.

```python
@harness.tool(
    mode="write",
    cost_usd=0.20,
    shadow_result=lambda order_id, amount_usd: {
        "refunded": True,
        "refund_id": f"re_shadow_{order_id}",
        "amount_usd": amount_usd,
    },
)
def issue_refund(order_id: str, amount_usd: float) -> dict[str, Any]:
    return payments.refund(order_id, amount_usd)
```

`dry_run_return` still works as a deprecated alias.

### Scoped mode overrides

`mode_override` changes the mode for the current thread or asyncio task only. It is backed by a `contextvars.ContextVar`, so concurrent requests keep their own mode.

```python
with harness.mode_override("shadow"):
    run_checkout_agent(order_id)

with harness.shadow_mode():  # shorthand for mode_override("shadow")
    run_checkout_agent(order_id)
```

`harness.effective_mode` reports the mode in force. Threads you start yourself do not inherit the override; wrap their work in its own `mode_override`.

### Scoped runs

`harness.run()` gives one request its own `run_id`, call counts, retry counters, and per-run spend. Concurrent threads and asyncio tasks that share a harness stay isolated.

```python
with harness.run(run_id="req-42"):
    handle_request()

async with harness.run():
    await handle_request_async()
```

`harness.new_run()` inside a scoped run resets only that run. Outside a scoped run, callers share the harness's default run, and `new_run()` resets that default.

## Policies

`PolicyEngine` checks, in order:

- per-tool max calls per run
- identical-argument retry loops
- USD spend ceiling per run
- global daily USD spend ceiling (UTC days, persisted ledger shared safely across processes)
- argument allowlists (a missing allowlisted argument blocks the call; put tool-specific allowlists in `ToolPolicy`) and denylists (searched recursively through dicts, lists, tuples, dataclasses, and custom objects such as Pydantic or attrs models). Matching is type-aware, so `True` never matches `1`.
- PII and secrets: email, card numbers (network prefix, length, and Luhn check), SSN, JWTs, AWS, Stripe, GitHub, Slack, Google and `sk-` style keys, bearer tokens, private keys, inline `password=...` secrets, and non-empty values under sensitive keys such as `api_key`, `password`, `authorization`, `token`, and `secret` (excluding common pagination keys like `page_token` unless their value matches a secret pattern)
- custom `blocked_patterns` regular expressions
- custom validator functions
- `on_write_attempt` approval hook for human-in-the-loop escalation (bypassed in `live`)

```python
from typing import Any

from shadowbrake import Harness, PolicyEngine, ToolPolicy


def approve(event: dict[str, Any]) -> bool:
    return bool(event["arguments"]["amount_usd"] <= 100)


policy = PolicyEngine(
    max_calls_per_tool=20,
    daily_spend_ceiling_usd=50.0,
    daily_ledger_path=".shadowbrake/daily.json",
    on_write_attempt=approve,
    tool_policies={
        "issue_refund": ToolPolicy(max_calls=3, allow_args={"currency": ["USD", "EUR"]}),
    },
)
harness = Harness(mode="enforce", policy=policy)
```

A blocked call raises `PolicyViolationError` and is written to the audit log as `policy_blocked`. If a validator or the approval hook raises, the call is blocked.

### Async tools

On async tools, validators and `on_write_attempt` may be `async def`. Kill-switch checks, audit writes, and daily-ledger updates run in a worker thread via `asyncio.to_thread`, so file locking and `fsync` do not stall the event loop. Sync tools still require synchronous hooks and raise a `TypeError` otherwise. A synchronous hook on an async tool still runs on the event loop, so use `async def` for anything that waits on I/O.

```python
async def approve(event: dict[str, Any]) -> bool:
    return await approvals.request(event["tool"], event["arguments"])
```

Retry-loop detection normalizes arguments first, so `datetime`, `Decimal`, `UUID`, `Path`, `bytes`, sets, enums, dataclasses, and custom objects all fingerprint deterministically. A corrupt daily ledger blocks spending instead of silently resetting to zero.

## Kill switch

Before every write, Shadowbrake checks:

- the storage backend (by default a state file at `.shadowbrake/killswitch`, next to the audit log)
- the environment variable `SHADOWBRAKE_KILL=1` (only empty, `0`, `false`, `no`, and `off` count as off; any other value trips it)
- an in-process trip via `harness.kill(..., persist=False)`

If any is active, the write raises `KillSwitchActiveError`. An unreadable or corrupt state file also counts as active. Reads still run unless `block_reads_on_kill=True`.

```bash
shadowbrake kill --reason "duplicate refunds in checkout agent"
shadowbrake status
shadowbrake resume
```

## Audit trail

Every tool call is appended to a JSONL log. Each record stores the run id, tool, arguments, caller file/line/function, policy decision, outcome, and cost, plus `prev_hash` and a SHA-256 `hash` chained from the previous record. PII and secrets are redacted before anything is written, including values under keys such as `api_key`, `authorization`, `password`, `token`, and `secret`. Your original objects are never modified. Pass `Harness(redact_audit=False)` to opt out.

```bash
shadowbrake inspect .shadowbrake/audit.jsonl
shadowbrake report .shadowbrake/audit.jsonl
shadowbrake report .shadowbrake/audit.jsonl --format markdown
```

`report --format` accepts `text` (default), `json`, or `markdown`. The Markdown form includes a per-tool table you can paste into a pull request before promoting an agent to `live`.

`report` verifies the hash chain and prints a shadow burn-in verdict: reads executed, writes intercepted, policy blocks, kill-switch blocks, tool errors, and estimated cost. Burn-in passes only when the chain is intact, the log contains shadow-mode events, no write executed while in shadow mode, and there are no policy blocks, kill-switch blocks, or tool errors.

## Storage backends

By default the kill switch, daily spend ledger, and audit log are local files, coordinated across processes on one host with `flock` and atomic writes. That suits a single machine or local development.

For multi-replica deployments such as Kubernetes or serverless, implement the backend protocols against shared storage (Redis, Postgres, OpenTelemetry, and so on) and pass them in. Shadowbrake ships the interfaces and the file implementations; you supply the networked ones.

| Protocol | Methods | Default |
| --- | --- | --- |
| `KillSwitchBackend` | `is_active()`, `trip(reason)`, `resume()` | `FileKillSwitchBackend` |
| `SpendLedgerBackend` | `reserve(day_key, amount_usd, ceiling_usd)`, `current_spend(day_key)` | `FileSpendLedgerBackend` |
| `AuditSink` | `append(entry)`, `check_writable()` | `FileAuditSink` |

```python
harness = Harness(
    mode="enforce",
    policy=PolicyEngine(daily_spend_ceiling_usd=50.0),
    kill_switch_backend=redis_kill_switch,
    spend_ledger=postgres_ledger,
    audit_sink=otel_sink,
)
```

You can also pass them to the individual classes: `KillSwitch(backend=...)`, `PolicyEngine(spend_ledger=...)`, and `AuditLog(sink=...)`. A `KillSwitchBackend` may optionally implement `read_state() -> tuple[str | None, str | None]` returning `(reason, tripped_at)` so every replica reports the current reason and timestamp. `reserve` must be atomic and return `True` when the amount was recorded. Backend errors fail closed. Records sent to a custom audit sink are hash-chained within each process.

## MCP stdio wrapper

Wrap any MCP server command. Write tools are intercepted in shadow mode. Classification uses an explicit list first, then name heuristics (`create_`, `delete_`, `update_`, `send_`, `refund_`, `drop_`, and similar). Unknown tools are treated as writes. Ambiguous names such as `query_db` and `fetch_url` are writes unless you list them in `read_tools`. Only `get_`, `list_`, `read_`, `search_`, `find_`, `describe_`, and `lookup_` are assumed to be reads.

```bash
shadowbrake mcp-wrap --write-tools refund_order,send_email -- python my_mcp_server.py
```

The proxy speaks newline-delimited JSON-RPC and Content-Length framing over stdio, including JSON-RPC batch arrays in both directions. It forwards reads and protocol messages, and answers shadowed writes with a structured result that says the call was intercepted. Server-to-client `sampling/createMessage` requests are rejected while the kill switch is active and recorded in the audit log in every mode. HTTP and SSE transports are not supported.

The proxy exits when the client closes stdin or the server exits. On SIGTERM it shuts down the server's process group and exits with code 143.

### Policy files

Configure the wrapper without writing glue code:

```bash
shadowbrake mcp-wrap --policy examples/policy.json -- python my_mcp_server.py
```

The same file can be loaded in Python with `Policy.from_json_file("policy.json")` and passed to `Harness(policy=...)`. See [examples/policy.json](examples/policy.json).

```json
{
  "version": 1,
  "mode": "shadow",
  "write_tools": ["refund_order"],
  "read_tools": ["order_status"],
  "max_calls_per_tool": 50,
  "max_identical_repeats": 2,
  "spend_ceiling_usd": 5.0,
  "daily_spend_ceiling_usd": 50.0,
  "block_pii": true,
  "blocked_patterns": {"drop_table": "(?i)\\bdrop\\s+table\\b"},
  "deny_args": {"environment": ["production"]},
  "tools": {
    "refund_order": {
      "max_calls": 3,
      "cost_usd": 0.2,
      "allow_args": {"currency": ["USD", "EUR"]},
      "shadow_result": {"refunded": true, "refund_id": "re_shadow_0001"}
    }
  }
}
```

Every key is optional. Unknown keys, duplicate keys, and wrong types are rejected.

| Key | Type | Meaning |
| --- | --- | --- |
| `version` | `1` | Schema version. |
| `mode` | `shadow`, `enforce`, `live` | MCP proxy mode. `--mode` overrides it. |
| `write_tools`, `read_tools` | list of strings | Explicit MCP tool classification. CLI lists are added to these. |
| `block_reads_on_kill` | boolean | Also block reads while the kill switch is active. |
| `redact_audit` | boolean | Redact PII and secrets in the audit log (default `true`). |
| `max_calls_per_tool` | integer | Per-tool call cap for each run. |
| `max_identical_repeats` | integer | Retry-loop cap for identical arguments. |
| `spend_ceiling_usd` | number | Spend cap per run. |
| `daily_spend_ceiling_usd` | number | Spend cap per UTC day. |
| `daily_ledger_path` | string | Ledger file, relative to the policy file. `mcp-wrap` defaults to `daily.json` next to the audit log. |
| `default_cost_usd` | number | Cost charged for each MCP tool call without its own `cost_usd`. |
| `block_pii` | boolean | Block calls whose arguments contain PII or secrets. |
| `blocked_patterns` | list of regexes, or object of name to regex | Block calls whose arguments match. |
| `allow_args`, `deny_args` | object of argument name to list | Argument allowlists (each key is required) and recursive denylists. |
| `tools` | object of tool name to tool policy | Per-tool overrides. |

Each entry in `tools` accepts `max_calls`, `max_identical_repeats`, `allow_args`, `deny_args`, `block_pii`, `cost_usd`, and `shadow_result`. `cost_usd` and `shadow_result` apply to MCP calls; a shadowed MCP call includes `shadow_result` in its structured response.

## CLI

```text
shadowbrake --version
shadowbrake status [--audit PATH] [--kill-path PATH] [--json]
shadowbrake kill [--reason TEXT] [--kill-path PATH] [--json]
shadowbrake resume [--kill-path PATH] [--json]
shadowbrake inspect AUDIT [--json]
shadowbrake report AUDIT [--format text|json|markdown] [--json]
shadowbrake mcp-wrap [--mode shadow|enforce|live] [--policy PATH] [--write-tools A,B]
                     [--read-tools C,D] [--audit PATH] [--kill-path PATH]
                     [--block-reads-on-kill] -- COMMAND ...
```

Exit codes: `0` success, `1` failed check or runtime error, `2` usage error or missing audit log or policy file.

## Demo

```bash
git clone https://github.com/braggsystems/shadowbrake.git
cd shadowbrake
pip install -e .
python examples/refund_agent_demo.py
```

The demo needs no API keys. It shows reads succeeding, a refund intercepted in shadow mode, a duplicate-refund retry loop blocked, a spend-cap block on the real refund amount, a kill-switch trip, and hash-chain verification.

## Development

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy
pytest --cov=shadowbrake
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE). Copyright (c) 2026 Bragg Systems.

---

Built by [Bragg Systems](https://braggsystems.com).

Pro and enterprise: team approval flows, hosted audit retention, and rollout support. Contact [hello@braggsystems.com](mailto:hello@braggsystems.com).
