from __future__ import annotations

import io
import json
import re
import threading
import types
import uuid
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from shadowbrake import (
    AuditLog,
    KillSwitch,
    PolicyEngine,
    PolicyViolationError,
    burn_in_report,
    redact,
)
from shadowbrake.audit import format_report, format_report_markdown
from shadowbrake.mcp_proxy import MCPShadowProxy
from shadowbrake.policy import PolicyDecision
from shadowbrake.redaction import find_sensitive, is_sensitive_key

from .conftest import Paths
from .test_mcp_proxy import call, req
from .test_v030 import MemKill, MemLedger, MemSink, ev

# 1. deny_args traversal for custom __repr__ / Pydantic-like / attrs-like objects


class ReprObj:
    def __init__(self, environment: str) -> None:
        self.environment = environment

    def __repr__(self) -> str:
        return f"ReprObj(environment={self.environment!r})"


class SlottedReprObj:
    __slots__ = ("__pydantic_extra__", "environment")

    def __init__(self, environment: str, extra: dict[str, Any] | None = None) -> None:
        self.environment = environment
        self.__pydantic_extra__ = extra or {}

    def __repr__(self) -> str:
        return "<SlottedReprObj>"


class DualStorage:
    __slots__ = ("__dict__", "environment")

    def __init__(self, environment: str) -> None:
        self.environment = environment
        self.__dict__["environment"] = environment

    def __repr__(self) -> str:
        return "<DualStorage>"


@pytest.mark.parametrize(
    "payload",
    [
        ReprObj("production"),
        SlottedReprObj("production"),
        SlottedReprObj("staging", extra={"environment": "production"}),
        DualStorage("production"),
        types.SimpleNamespace(nested=ReprObj("production")),
    ],
)
def test_denylist_inspects_objects_with_custom_repr(payload: Any) -> None:
    engine = PolicyEngine(deny_args={"environment": ["production"]})
    assert ev(engine, payload=payload).rules == ["denylist"]


def test_denylist_skips_leaves_types_routines_and_modules() -> None:
    engine = PolicyEngine(deny_args={"environment": ["production"]})
    safe_payload = {
        "cls": ReprObj,
        "fn": len,
        "mod": types,
        "frac": Fraction(1, 2),
        "dec": Decimal("3.14"),
        "uid": uuid.UUID(int=1),
        "path": Path("/tmp/a"),
        "pat": re.compile("abc"),
        "ok": ReprObj("staging"),
    }
    assert ev(engine, payload=safe_payload).allowed


# 2. Multi-replica KillSwitchBackend state and stale-reason clearing


class StatefulKillBackend:
    def __init__(self) -> None:
        self.active = False
        self.reason: str | None = None
        self.tripped_at: str | None = None

    def is_active(self) -> bool:
        return self.active

    def trip(self, reason: str) -> None:
        self.active = True
        self.reason = reason
        self.tripped_at = "2026-12-28T00:00:00+00:00"

    def resume(self) -> None:
        self.active = False
        self.reason = None
        self.tripped_at = None

    def read_state(self) -> tuple[str | None, str | None]:
        return self.reason, self.tripped_at


def test_kill_switch_backend_read_state_across_replicas() -> None:
    shared = StatefulKillBackend()
    replica_a = KillSwitch(backend=shared)
    replica_b = KillSwitch(backend=shared)
    replica_c = KillSwitch(backend=shared)

    replica_a.trip("incident-1")
    assert replica_c.status()["reason"] == "incident-1"
    assert replica_c.status()["tripped_at"] == "2026-12-28T00:00:00+00:00"

    replica_b.resume()
    replica_b.trip("incident-2")
    assert replica_a.status()["reason"] == "incident-2"
    assert replica_b.status()["reason"] == "incident-2"
    assert replica_c.status()["reason"] == "incident-2"


def test_kill_switch_backend_read_state_failure_and_stale_clear() -> None:
    class BrokenReader(StatefulKillBackend):
        def read_state(self) -> tuple[str | None, str | None]:
            raise RuntimeError("boom")

    broken = BrokenReader()
    broken.trip("x")
    ks = KillSwitch(backend=broken)
    status = ks.status()
    assert status["active"] is True
    assert status["reason"] == "kill switch backend active"
    assert status["tripped_at"] is None

    # 3-method backend without read_state clears stale cached reason once inactive is observed.
    mem = MemKill()
    ks_a = KillSwitch(backend=mem)
    ks_b = KillSwitch(backend=mem)
    ks_a.trip("old-reason")
    assert ks_a.status()["reason"] == "old-reason"
    ks_b.resume()
    assert ks_a.status()["active"] is False
    ks_b.trip("new-reason")
    assert ks_a.status()["reason"] == "kill switch backend active"


# 3. SpendLedgerBackend concurrency without holding PolicyEngine lock + rollback


def test_spend_ledger_reserve_runs_concurrently_across_scoped_runs(paths: Paths) -> None:
    barrier = threading.Barrier(2)

    class ConcurrentLedger(MemLedger):
        def __init__(self) -> None:
            super().__init__()
            self._guard = threading.Lock()

        def reserve(self, day_key: str, amount_usd: float, ceiling_usd: float | None) -> bool:
            # Both scoped runs must enter reserve() concurrently; any process-wide lock deadlocks.
            barrier.wait(timeout=2.0)
            with self._guard:
                return super().reserve(day_key, amount_usd, ceiling_usd)

    ledger = ConcurrentLedger()
    policy = PolicyEngine(
        spend_ceiling_usd=10.0, daily_spend_ceiling_usd=100.0, spend_ledger=ledger
    )
    h = paths.harness(mode="live", policy=policy)
    tool = h.tool(cost_usd=2.0, name="t")(lambda: "ok")

    errors: list[BaseException] = []

    def worker(run_name: str) -> None:
        try:
            with h.run(run_name):
                assert tool() == "ok"
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in ("r1", "r2")]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert errors == []
    assert list(ledger.data.values()) == [4.0]


def test_reserve_rolls_back_run_spend_on_daily_rejection_or_error() -> None:
    class RejectingLedger(MemLedger):
        def reserve(self, day_key: str, amount_usd: float, ceiling_usd: float | None) -> bool:
            return False

    class FailingLedger(MemLedger):
        def reserve(self, day_key: str, amount_usd: float, ceiling_usd: float | None) -> bool:
            raise ConnectionError("redis down")

    class FullLedger(MemLedger):
        def current_spend(self, day_key: str) -> float:
            return 10.0

    ok = PolicyDecision(allowed=True)

    p1 = PolicyEngine(
        spend_ceiling_usd=20.0, daily_spend_ceiling_usd=5.0, spend_ledger=RejectingLedger()
    )
    assert not p1._reserve(ok, 3.0, counts_toward_daily=True).allowed
    assert p1.run_spend_usd == 0.0

    p2 = PolicyEngine(
        spend_ceiling_usd=20.0, daily_spend_ceiling_usd=5.0, spend_ledger=FailingLedger()
    )
    assert not p2._reserve(ok, 3.0, counts_toward_daily=True).allowed
    assert p2.run_spend_usd == 0.0

    # Shadow mode (counts_toward_daily=False) also rolls back tentative run spend on daily breach.
    p3 = PolicyEngine(
        spend_ceiling_usd=20.0, daily_spend_ceiling_usd=5.0, spend_ledger=FullLedger()
    )
    assert not p3._reserve(ok, 3.0, counts_toward_daily=False).allowed
    assert p3.run_spend_usd == 0.0


# 4. MCP server batch response auditing/reassembly & burn-in sampling stats


def test_mcp_server_batch_audits_responses_and_reassembles_client_batch(paths: Paths) -> None:
    sink = MemSink()
    proxy = MCPShadowProxy(
        ["srv"], mode="live", kill_switch=KillSwitch(paths.kill), audit_sink=sink
    )
    child, client = io.BytesIO(), io.BytesIO()
    proxy._child_stdin = child

    # Forward a single read request and a client batch request.
    proxy._handle_client_message(call(1, "get_order"), child, client)
    proxy._handle_client_message([call(2, "get_order"), call(3, "refund_order")], child, client)

    # Server replies with a JSON-RPC batch array mixing a standalone response,
    # both client-batch responses, and a sampling request.
    server_batch = [
        {"jsonrpc": "2.0", "id": 1, "result": {"content": [], "isError": False}},
        {"jsonrpc": "2.0", "id": 2, "result": {"content": [], "isError": False}},
        {"jsonrpc": "2.0", "id": 3, "result": {"content": [], "isError": True}},
        req("s1", "sampling/createMessage", maxTokens=16),
    ]
    proxy._handle_server_message(server_batch, client)

    lines = [json.loads(line) for line in client.getvalue().splitlines() if line.strip()]
    # Client receives the reassembled client batch [2, 3] and remaining server batch [1, "s1"].
    assert len(lines) == 2
    assert [m["id"] for m in lines[0]] == [2, 3]
    assert [m["id"] for m in lines[1]] == [1, "s1"]

    outcomes = [(r.get("tool"), r["outcome"]) for r in sink.rows]
    assert outcomes == [
        ("get_order", "executed"),
        ("get_order", "executed"),
        ("refund_order", "error"),
        ("sampling/createMessage", "sampling_observed"),
    ]


def test_burn_in_report_counts_sampling_observed(paths: Paths) -> None:
    log = AuditLog(paths.audit)
    log.append(
        {
            "run_id": "mcp",
            "event": "mcp_tool_call",
            "tool": "get_order",
            "tool_mode": "read",
            "harness_mode": "shadow",
            "outcome": "executed",
            "cost_usd": 0.0,
        }
    )
    log.append(
        {
            "run_id": "mcp",
            "event": "mcp_sampling",
            "tool": "sampling/createMessage",
            "harness_mode": "shadow",
            "outcome": "sampling_observed",
            "cost_usd": 0.0,
        }
    )
    report = burn_in_report(paths.audit)
    assert report["sampling_observed"] == 1
    assert report["burn_in_passed"] is True
    assert "Sampling observed:     1" in format_report(report)
    assert "| Sampling observed | 1 |" in format_report_markdown(report)


# 5. Pagination tokens are not flagged as secrets unless their value is a real secret


@pytest.mark.parametrize(
    "key",
    [
        "page_token",
        "next_page_token",
        "prev_page_token",
        "previous_page_token",
        "continuation_token",
        "cursor_token",
        "sync_token",
    ],
)
def test_pagination_token_keys_not_false_positives(paths: Paths, key: str) -> None:
    assert not is_sensitive_key(key)
    assert find_sensitive({key: "cursor_abc123"}) is None
    assert redact({key: "cursor_abc123"}) == {key: "cursor_abc123"}

    # Real secret patterns inside those fields are still caught and redacted.
    secret = "ghp_" + "a" * 24
    assert find_sensitive({key: secret}) == "github_token"
    assert redact({key: secret}) == {key: "[REDACTED:github_token]"}

    h = paths.harness(mode="shadow", policy=PolicyEngine(block_pii=True))

    @h.tool(mode="read")
    def list_items(**kwargs: Any) -> str:
        return "ok"

    assert list_items(**{key: "cursor_abc123"}) == "ok"
    with pytest.raises(PolicyViolationError, match="github_token"):
        list_items(**{key: secret})
