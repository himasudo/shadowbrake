from __future__ import annotations

import asyncio
import builtins
import contextlib
import dataclasses
import datetime as dt
import enum
import io
import json
import os
import sys
import threading
from collections import deque, namedtuple
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest

from shadowbrake import (
    AuditLog,
    AuditLogError,
    AuditSink,
    ConfigurationError,
    FileAuditSink,
    FileKillSwitchBackend,
    FileSpendLedgerBackend,
    Harness,
    HarnessMode,
    KillSwitch,
    KillSwitchActiveError,
    KillSwitchBackend,
    PolicyEngine,
    PolicyViolationError,
    SpendLedgerBackend,
    ToolPolicy,
    redact,
)
from shadowbrake._io import sidecar_lock
from shadowbrake._serialize import MAX_DEPTH
from shadowbrake.backends import _LedgerError, _MemorySpendLedger
from shadowbrake.mcp_proxy import READ_PREFIXES, MCPShadowProxy, classify_tool
from shadowbrake.policy import PolicyDecision, _resolve_cost, _signature
from shadowbrake.redaction import find_pii, find_sensitive, is_credit_card

from .conftest import Paths, shadow_of
from .test_mcp_proxy import call, drive, encode, make_proxy, req, server

__all__ = ["server"]


def ev(engine: PolicyEngine, mode: str = "enforce", **kwargs: Any) -> PolicyDecision:
    return engine.evaluate(
        tool="t", tool_mode="write", args=(), kwargs=kwargs, cost_usd=0.0, harness_mode=mode
    )


# 1. Fail-closed defaults


def test_tool_defaults_to_write(paths: Paths) -> None:
    h = paths.harness()
    ran: list[int] = []
    tool = h.tool()(lambda: ran.append(1))
    shadow_of(tool())
    assert ran == []
    assert tool.__dict__["_shadowbrake"]["mode"] == "write"


def test_ambiguous_mcp_prefixes_fail_closed() -> None:
    assert "query_" not in READ_PREFIXES
    assert "fetch_" not in READ_PREFIXES
    for name in ("query_db", "fetch_url"):
        assert classify_tool(name) == "write"
        assert classify_tool(name, read_tools=[name]) == "read"


# 2. allow_args and deny_args


def test_allowlist_requires_key() -> None:
    engine = PolicyEngine(allow_args={"currency": ["USD"]})
    decision = ev(engine, amount=5)
    assert decision.rules == ["allowlist"]
    assert "missing" in decision.reasons[0]
    assert ev(engine, currency="USD").allowed


@dataclasses.dataclass
class Payload:
    environment: str


class Obj:
    def __init__(self) -> None:
        self.environment = "production"


class Slots:
    __slots__ = ("environment",)

    def __init__(self) -> None:
        self.environment = "production"


class OneSlot:
    __slots__ = "environment"

    def __init__(self) -> None:
        self.environment = "production"


NT = namedtuple("NT", "environment")


class Key(enum.Enum):
    ENV = "environment"


@pytest.mark.parametrize(
    "payload",
    [
        {"environment": "production"},
        [{"x": {"environment": "production"}}],
        ({"environment": "production"},),
        deque([{"environment": "production"}]),
        Payload("production"),
        Obj(),
        Slots(),
        OneSlot(),
        NT("production"),
        {Key.ENV: "production"},
        {"environment": ["dev", "production"]},
    ],
)
def test_denylist_is_recursive(payload: Any) -> None:
    engine = PolicyEngine(deny_args={"environment": ["production"]})
    assert ev(engine, payload=payload).rules == ["denylist"]


def test_denylist_cycles_and_depth() -> None:
    engine = PolicyEngine(deny_args={"environment": ["production"]})
    loop: dict[str, Any] = {"environment": "dev", "when": dt.date(2026, 1, 1)}
    loop["self"] = loop
    assert ev(engine, payload=loop).allowed
    deep: Any = {"a": 1}
    for _ in range(MAX_DEPTH + 2):
        deep = [deep]
    assert ev(engine, payload=deep).rules == ["denylist"]


def test_type_safe_matching() -> None:
    allow = PolicyEngine(allow_args={"flag": [1]})
    assert ev(allow, flag=1).allowed
    assert not ev(allow, flag=True).allowed
    deny = PolicyEngine(deny_args={"flag": [0]})
    assert ev(deny, flag=False).allowed
    assert not ev(deny, flag=0).allowed
    nested = PolicyEngine(deny_args={"v": [[1, {"a": 0}]]})
    assert ev(nested, v=[True, {"a": 0}]).allowed
    assert ev(nested, v=[1, {"a": False}]).allowed
    assert not ev(nested, v=[1, {"a": 0}]).allowed
    assert ev(PolicyEngine(allow_args={"v": [True]}), v=True).allowed


# 3. Secrets and cards


def test_block_pii_catches_sensitive_keys(paths: Paths) -> None:
    h = paths.harness(policy=PolicyEngine(block_pii=True))

    @h.tool(mode="write")
    def send_webhook(api_key: str) -> str:
        return "sent"

    with pytest.raises(PolicyViolationError, match="sensitive_key"):
        send_webhook(api_key="plain-secret")
    shadow_of(send_webhook(api_key=""))


@pytest.mark.parametrize("key", ["api_key", "password", "authorization", "token", "secret"])
def test_find_sensitive_keys(key: str) -> None:
    assert find_sensitive({"outer": [{key: "value"}]}) == "sensitive_key"
    assert find_pii({key: 42}) == "sensitive_key"
    empties: list[Any] = [None, "", [], {}, False]
    for empty in empties:
        assert find_sensitive({key: empty}) is None


@pytest.mark.parametrize(
    "text",
    [
        "password=hunter2",
        "bearer abcdefghijklmnop",
        "sk_live_" + "a" * 12,
        "sk_test_" + "a" * 12,
        "ghp_" + "a" * 24,
        "AKIA" + "A" * 16,
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
    ],
)
def test_find_sensitive_inline(text: str) -> None:
    assert find_sensitive({"body": text}) is not None


def _with_luhn(prefix: str) -> str:
    for d in "0123456789":
        candidate = prefix + d
        total = 0
        for i, c in enumerate(reversed(candidate)):
            n = int(c) * (2 if i % 2 else 1)
            total += n - 9 if n > 9 else n
        if total % 10 == 0:
            return candidate
    raise AssertionError  # pragma: no cover


@pytest.mark.parametrize(
    "card",
    [
        "4242424242424242",
        "4242 4242 4242 4242",
        "4242-4242-4242-4242",
        "5555555555554444",
        "2223003122003222",
        "378282246310005",
        "6011111111111117",
        _with_luhn("650000000000000"),
        _with_luhn("645000000000000"),
        "36227206271667",
        _with_luhn("3000000000000"),
        "3566002020360505",
    ],
)
def test_real_card_formats_flagged(card: str) -> None:
    assert find_pii(f"card {card}.") == "credit_card"
    assert card not in redact(f"card {card}")


@pytest.mark.parametrize(
    "value",
    [
        _with_luhn("17592884729911706"),  # Snowflake-style ID
        "175928847299117063",
        _with_luhn("170000000000"),  # millisecond timestamp
        "1735689600000",
        _with_luhn("990000000000000"),
        _with_luhn("42000000000000"),  # Visa prefix, invalid length
        _with_luhn("370000000000000"),  # Amex prefix, invalid length
        _with_luhn("200000000000000"),
        "4242424242424241",  # bad Luhn
        "4242 4242-4242 4242",
    ],
)
def test_non_card_numbers_ignored(value: str) -> None:
    assert find_pii({"id": value}) is None
    assert redact({"id": value}) == {"id": value}


def test_card_helper_edges() -> None:
    assert not is_credit_card("4242")
    assert find_pii({"snowflake": int(_with_luhn("17592884729911706"))}) is None


# 4. Scoped runs


def test_scoped_run_sync(paths: Paths) -> None:
    policy = PolicyEngine()
    h = paths.harness(mode="live", policy=policy)
    tool = h.tool(cost_usd=1.0, name="t")(lambda: 1)
    tool()
    with h.run("inner"):
        assert h.run_id == "inner"
        assert policy.run_spend_usd == 0.0
        tool()
        tool()
        assert policy._calls == {"t": 2}
        assert sum(policy._identical.values()) == 2
        assert h.new_run("next") == "next"
        assert policy._calls == {}
        h.run_id = "renamed"
        assert h.run_id == "renamed"
        policy.run_spend_usd = 0.5
        assert policy.run_spend_usd == 0.5
    assert h.run_id == "test-run"
    assert policy._calls == {"t": 1}
    assert policy.run_spend_usd == 1.0
    assert h.new_run("fresh") == "fresh"
    assert policy._calls == {}


def test_scoped_runs_isolated_across_tasks(paths: Paths) -> None:
    policy = PolicyEngine(max_calls_per_tool=3)
    h = paths.harness(mode="live", policy=policy)

    @h.tool(cost_usd=1.0, name="t")
    async def t(n: int) -> int:
        await asyncio.sleep(0)
        return n

    async def worker(name: str, count: int, reset: bool) -> tuple[str, int, float]:
        async with h.run(name):
            for i in range(count):
                await t(i)
                await asyncio.sleep(0.001)
            if reset:
                h.new_run("reset")
            await asyncio.sleep(0.01)
            return h.run_id, policy._calls.get("t", 0), policy.run_spend_usd

    async def main() -> list[tuple[str, int, float]]:
        return list(await asyncio.gather(worker("a", 2, False), worker("b", 3, False)))

    assert asyncio.run(main()) == [("a", 2, 2.0), ("b", 3, 3.0)]

    async def with_reset() -> list[tuple[str, int, float]]:
        return list(await asyncio.gather(worker("c", 2, False), worker("d", 1, True)))

    assert asyncio.run(with_reset()) == [("c", 2, 2.0), ("reset", 0, 0.0)]
    assert h.run_id == "test-run"
    assert policy.run_spend_usd == 0.0
    ids = [r["run_id"] for r in h.audit]
    assert ids.count("a") == 2
    assert ids.count("b") == 3


def test_scoped_runs_isolated_across_threads(paths: Paths) -> None:
    policy = PolicyEngine()
    h = paths.harness(mode="live", policy=policy)
    tool = h.tool(cost_usd=1.0, name="t")(lambda: 1)
    barrier = threading.Barrier(2)
    seen: dict[str, tuple[str, float]] = {}

    def worker(name: str) -> None:
        with h.run(name):
            tool()
            barrier.wait()
            seen[name] = (h.run_id, policy.run_spend_usd)

    threads = [threading.Thread(target=worker, args=(n,)) for n in ("x", "y")]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert seen == {"x": ("x", 1.0), "y": ("y", 1.0)}


# 5. Async support


def test_async_validators_and_approval(paths: Paths) -> None:
    async def validator(tool: str, args: dict[str, Any]) -> bool:
        await asyncio.sleep(0)
        return bool(args["n"] >= 0)

    async def approve(event: dict[str, Any]) -> bool:
        await asyncio.sleep(0)
        return bool(event["arguments"]["n"] < 10)

    h = paths.harness(
        mode="enforce", policy=PolicyEngine(validators=[validator], on_write_attempt=approve)
    )

    @h.tool()
    async def w(n: int) -> int:
        return n

    @h.tool()
    async def gen(n: int) -> AsyncIterator[int]:
        yield n

    async def main() -> None:
        assert await w(1) == 1
        assert [i async for i in gen(2)] == [2]
        with pytest.raises(PolicyViolationError, match="validator"):
            await w(-1)
        with pytest.raises(PolicyViolationError, match="approval"):
            await w(20)

    asyncio.run(main())

    sync = h.tool()(lambda n: n)
    with pytest.raises(TypeError, match="async validators are supported only on async tools"):
        sync(1)
    h.policy.validators = []
    with pytest.raises(TypeError, match="async approval hooks are supported only on async tools"):
        sync(1)


def test_async_hook_failures(paths: Paths) -> None:
    async def bad_validator(tool: str, args: dict[str, Any]) -> bool:
        raise RuntimeError

    async def bad_hook(event: dict[str, Any]) -> bool:
        raise RuntimeError

    async def w() -> int:
        return 1

    h = paths.harness(mode="enforce", policy=PolicyEngine(validators=[bad_validator]))
    with pytest.raises(PolicyViolationError, match="RuntimeError"):
        asyncio.run(h.tool()(w)())
    h2 = paths.harness(mode="enforce", policy=PolicyEngine(on_write_attempt=bad_hook))
    with pytest.raises(PolicyViolationError, match="approval hook failed"):
        asyncio.run(h2.tool()(w)())
    h3 = paths.harness(mode="enforce", policy=PolicyEngine(validators=[lambda t, a: True]))
    assert asyncio.run(h3.tool()(w)()) == 1


def test_async_io_runs_off_the_event_loop(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    ledger = FileSpendLedgerBackend(paths.daily)
    h = paths.harness(
        mode="enforce", policy=PolicyEngine(daily_spend_ceiling_usd=10, spend_ledger=ledger)
    )
    threads: dict[str, int] = {}

    def spy(obj: Any, attr: str) -> None:
        original = getattr(obj, attr)

        def wrapper(*args: Any, **kwargs: Any) -> Any:
            threads[attr] = threading.get_ident()
            return original(*args, **kwargs)

        monkeypatch.setattr(obj, attr, wrapper)

    spy(h.kill_switch, "status")
    spy(h.audit, "append")
    spy(ledger, "reserve")
    spy(ledger, "current_spend")

    @h.tool(cost_usd=1.0)
    async def w() -> int:
        return 1

    async def main() -> int:
        await w()
        return threading.get_ident()

    loop_thread = asyncio.run(main())
    assert set(threads) == {"status", "append", "reserve", "current_spend"}
    assert loop_thread not in threads.values()


def test_async_policy_override_and_cancellation(paths: Paths) -> None:
    class Custom(PolicyEngine):
        def evaluate(self, **kwargs: Any) -> PolicyDecision:
            return PolicyDecision(allowed=True)

    async def w() -> int:
        return 1

    h = paths.harness(mode="live", policy=Custom())
    assert asyncio.run(h.tool()(w)()) == 1

    async def slow_approval(event: dict[str, Any]) -> bool:
        await asyncio.sleep(10)
        return True

    h2 = paths.harness(mode="enforce", policy=PolicyEngine(on_write_attempt=slow_approval))
    tool = h2.tool()(w)

    async def main() -> None:
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(tool(), 0.05)

    asyncio.run(main())
    assert h2.audit.read()[-1]["error"] == "CancelledError"


# 6. Dynamic cost


def test_dynamic_cost(paths: Paths) -> None:
    policy = PolicyEngine(spend_ceiling_usd=100)
    h = paths.harness(mode="live", policy=policy)

    @h.tool(cost_usd=lambda order_id, amount_usd: amount_usd)
    def refund(order_id: str, amount_usd: float = 10.0, reason: str = "") -> str:
        return order_id

    refund("a", 40.0, "x")
    refund(order_id="b")
    assert policy.run_spend_usd == 50.0
    assert h.audit.read()[0]["cost_usd"] == 40.0
    with pytest.raises(PolicyViolationError, match="spend ceiling"):
        refund("c", 60.0)


@pytest.mark.parametrize(
    "fn",
    [
        lambda: -1.0,
        lambda: float("nan"),
        lambda: float("inf"),
        lambda: None,
        lambda: 1 / 0,
    ],
)
def test_dynamic_cost_fails_closed(paths: Paths, fn: Any) -> None:
    h = paths.harness(mode="live")
    ran: list[int] = []
    tool = h.tool(cost_usd=fn)(lambda: ran.append(1))
    with pytest.raises(PolicyViolationError, match="cost_usd"):
        tool()
    assert ran == []
    assert h.audit.read()[-1]["policy"]["rules"] == ["cost"]


def test_dynamic_cost_binding_shapes() -> None:
    def tool(a: float, /, b: float = 2.0, **extra: Any) -> None:
        pass

    sig = _signature(tool)

    def posonly(a: float, /, b: float) -> float:
        return a + b

    def kw(**values: Any) -> float:
        return float(values["c"])

    def optional(a: float, z: float = 1.0) -> float:
        return a + z

    assert _resolve_cost(posonly, sig, (1.0,), {}) == 3.0
    assert _resolve_cost(kw, sig, (1.0,), {"c": 4}) == 4.0
    assert _resolve_cost(optional, sig, (1.0,), {}) == 2.0
    assert _resolve_cost(lambda *args: args[0], sig, (5.0,), {}) == 5.0
    assert _resolve_cost(lambda x: x, sig, (6.0,), {}) == 6.0
    assert _resolve_cost(lambda a: a, None, (), {"a": 7}) == 7.0
    assert _resolve_cost(lambda a: a, None, (8,), {}) == 8.0
    assert _resolve_cost(lambda *a, **k: 9, sig, (), {}) == 9.0
    with pytest.raises(TypeError):
        _resolve_cost(lambda: 1, sig, (1.0, 2.0, 3.0), {})


def test_mcp_dynamic_cost_and_audit_precheck(paths: Paths) -> None:
    engine = PolicyEngine(
        tool_policies={
            "refund_order": ToolPolicy(cost_usd=lambda amount: amount),
            "send_x": ToolPolicy(cost_usd=lambda amount: -1),
        },
        daily_ledger_path=paths.daily,
    )
    proxy = MCPShadowProxy(["srv"], mode="live", audit_path=paths.audit, policy=engine)
    child, client = io.BytesIO(), io.BytesIO()
    proxy._handle_client_message(call(1, "refund_order", amount=3), child, client)
    assert engine.run_spend_usd == 3.0
    proxy._handle_client_message(call(2, "send_x", amount=3), child, client)
    assert "cost_usd" in json.loads(client.getvalue())["error"]["message"]

    paths.audit.write_text("corrupt\n")
    before = paths.daily.read_text()
    with pytest.raises(AuditLogError):
        proxy._handle_client_message(call(3, "refund_order", amount=5), child, client)
    assert paths.daily.read_text() == before
    assert engine.run_spend_usd == 3.0


# 7. Modes


@pytest.mark.parametrize(
    ("mode", "executed", "hook_calls"),
    [("shadow", False, 1), ("enforce", True, 1), ("live", True, 0)],
)
def test_three_stage_modes(
    paths: Paths, mode: HarnessMode, executed: bool, hook_calls: int
) -> None:
    hooks: list[Any] = []
    ran: list[int] = []
    h = paths.harness(mode=mode, policy=PolicyEngine(on_write_attempt=hooks.append))
    h.tool()(lambda: ran.append(1))()
    assert bool(ran) is executed
    assert len(hooks) == hook_calls


def test_enforce_gates_and_live_still_enforces(paths: Paths) -> None:
    policy = PolicyEngine(on_write_attempt=lambda e: False, max_calls_per_tool=1)
    h = paths.harness(mode="enforce", policy=policy)
    tool = h.tool(name="t")(lambda: "ran")
    with pytest.raises(PolicyViolationError, match="approval"):
        tool()
    h.new_run()
    h.set_mode("live")
    assert tool() == "ran"
    with pytest.raises(PolicyViolationError, match="max calls"):
        tool()
    h.new_run()
    h.kill("stop")
    with pytest.raises(KillSwitchActiveError):
        tool()


# 8. Backends


class MemKill:
    def __init__(self) -> None:
        self.active = False

    def is_active(self) -> bool:
        return self.active

    def trip(self, reason: str) -> None:
        self.active = True

    def resume(self) -> None:
        self.active = False


class MemLedger:
    def __init__(self) -> None:
        self.data: dict[str, float] = {}

    def reserve(self, day_key: str, amount_usd: float, ceiling_usd: float | None) -> bool:
        total = self.data.get(day_key, 0.0) + amount_usd
        if ceiling_usd is not None and total > ceiling_usd:
            return False
        self.data[day_key] = total
        return True

    def current_spend(self, day_key: str) -> float:
        return self.data.get(day_key, 0.0)


class MemSink:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def append(self, entry: dict[str, Any]) -> None:
        self.rows.append(entry)

    def check_writable(self) -> None:
        return None

    def __iter__(self) -> Iterator[dict[str, Any]]:
        return iter(self.rows)


def test_custom_backends_without_filesystem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    kill, ledger, sink = MemKill(), MemLedger(), MemSink()
    assert isinstance(kill, KillSwitchBackend)
    assert isinstance(ledger, SpendLedgerBackend)
    assert isinstance(sink, AuditSink)

    def no_fs(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("filesystem touched")

    with monkeypatch.context() as m:
        m.setattr(os, "open", no_fs)
        m.setattr(os, "lstat", no_fs)
        m.setattr(os, "stat", no_fs)
        m.setattr(builtins, "open", no_fs)
        m.setattr(io, "open", no_fs)
        h = Harness(
            mode="live",
            policy=PolicyEngine(daily_spend_ceiling_usd=5),
            kill_switch_backend=kill,
            spend_ledger=ledger,
            audit_sink=sink,
        )
        tool = h.tool(cost_usd=2.0, name="t")(lambda: "ok")
        assert tool() == "ok"
        assert tool() == "ok"
        with pytest.raises(PolicyViolationError, match="daily spend"):
            tool()
        h.kill("halt")
        assert kill.is_active()
        with pytest.raises(KillSwitchActiveError, match="halt"):
            tool()
        h.resume()
        assert not kill.is_active()
        h.audit.check_writable()
        rows = h.audit.read()
    assert [r["outcome"] for r in rows] == [
        "executed",
        "executed",
        "policy_blocked",
        "kill_tripped",
        "kill_blocked",
        "kill_resumed",
    ]
    assert rows[1]["prev_hash"] == rows[0]["hash"]
    assert list(ledger.data.values()) == [4.0]
    assert list(tmp_path.iterdir()) == []


def test_file_backends_satisfy_protocols(paths: Paths) -> None:
    kill = FileKillSwitchBackend(paths.kill)
    ledger = FileSpendLedgerBackend(paths.daily)
    sink = FileAuditSink(paths.audit)
    assert isinstance(kill, KillSwitchBackend)
    assert isinstance(ledger, SpendLedgerBackend)
    assert isinstance(sink, AuditSink)
    assert ledger.reserve("d", 1.0, 2.0)
    assert not ledger.reserve("d", 2.0, 2.0)
    assert ledger.current_spend("d") == 1.0
    mem = _MemorySpendLedger()
    assert not mem.reserve("d", 3.0, 2.0)
    sink.check_writable()
    sink.append({"a": 1})
    log = AuditLog(sink=sink)
    log.append({"b": 2})
    assert len(log.read()) == 2
    engine = PolicyEngine(spend_ledger=ledger)
    assert engine.daily_ledger_path == paths.daily
    assert engine.spend_ledger is ledger
    assert KillSwitch(backend=kill).path == paths.kill
    with sidecar_lock(paths.daily), sidecar_lock(paths.daily):
        pass


def test_backend_misconfiguration(paths: Paths) -> None:
    bad: Any = object()
    with pytest.raises(ConfigurationError):
        KillSwitch(paths.kill, backend=MemKill())
    with pytest.raises(ConfigurationError):
        KillSwitch(backend=bad)
    with pytest.raises(ConfigurationError):
        AuditLog()
    with pytest.raises(ConfigurationError):
        AuditLog(sink=bad)
    with pytest.raises(ConfigurationError):
        PolicyEngine(spend_ledger=bad)
    with pytest.raises(ConfigurationError):
        PolicyEngine(spend_ledger=MemLedger(), daily_ledger_path=paths.daily)
    with pytest.raises(ConfigurationError):
        Harness(policy=PolicyEngine(daily_ledger_path=paths.daily), spend_ledger=MemLedger())
    with pytest.raises(ConfigurationError):
        Harness(kill_switch_path=paths.kill, kill_switch_backend=MemKill())


def test_failing_backends_fail_closed() -> None:
    class BadKill(MemKill):
        def is_active(self) -> bool:
            raise ConnectionError

    ks = KillSwitch(backend=BadKill())
    assert ks.is_active()
    assert "unavailable" in ks.status()["reason"]
    other = MemKill()
    other.active = True
    assert KillSwitch(backend=other).status()["reason"] == "kill switch backend active"

    class BadLedger(MemLedger):
        def reserve(self, day_key: str, amount_usd: float, ceiling_usd: float | None) -> bool:
            raise ConnectionError

        def current_spend(self, day_key: str) -> float:
            raise ConnectionError

    capped = PolicyEngine(daily_spend_ceiling_usd=5, spend_ledger=BadLedger())
    assert ev(capped).rules == ["daily_spend_ceiling"]
    ok = PolicyDecision(allowed=True)
    assert capped._reserve(ok, 1.0, counts_toward_daily=True).rules == ["daily_spend_ceiling"]

    class Refusing(MemLedger):
        def reserve(self, day_key: str, amount_usd: float, ceiling_usd: float | None) -> bool:
            return False

    refusing = PolicyEngine(daily_spend_ceiling_usd=5, spend_ledger=Refusing())
    assert refusing._reserve(ok, 1.0, counts_toward_daily=True).rules == ["daily_spend_ceiling"]
    with pytest.raises(_LedgerError):
        refusing.record_spend(1.0, counts_toward_daily=True)

    class Full(Refusing):
        def current_spend(self, day_key: str) -> float:
            return 5.0

    racing = PolicyEngine(daily_spend_ceiling_usd=5, spend_ledger=Full())
    assert "projected" in racing._reserve(ok, 1.0, counts_toward_daily=True).reasons[0]

    class BadSink:
        def __init__(self, exc: Exception) -> None:
            self.exc = exc

        def append(self, entry: dict[str, Any]) -> None:
            raise self.exc

        def check_writable(self) -> None:
            raise self.exc

    for exc in (ConnectionError("down"), AuditLogError("down")):
        log = AuditLog(sink=BadSink(exc))
        with pytest.raises(AuditLogError):
            log.append({})
        with pytest.raises(AuditLogError):
            log.check_writable()
        with pytest.raises(AuditLogError, match="read back"):
            log.read()


# 9. MCP batch and sampling


def test_mcp_batch(paths: Paths, server: list[str]) -> None:
    batch = [
        call(1, "get_order"),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        call(2, "refund_order"),
        req(3, "ping"),
        42,
        call(1, "get_order"),
        req([9], "ping"),
        {"jsonrpc": "2.0", "id": 77, "result": {}},
    ]
    replies: list[Any] = drive(make_proxy(paths, server), encode(batch))
    arrays = [r for r in replies if isinstance(r, list)]
    assert len(arrays) == 1
    out = arrays[0]
    assert [r["id"] for r in out] == [1, 2, 3, None, 1, None]
    assert out[0]["result"]["content"][0]["text"] == "executed:get_order"
    assert out[1]["result"]["structuredContent"]["shadowbrake"] == "intercepted"
    assert out[2]["result"]["echo"] == "ping"
    assert [r["error"]["code"] for r in out[3:]] == [-32600, -32600, -32600]


def test_mcp_notification_only_batch(paths: Paths, server: list[str]) -> None:
    batch = [{"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "refund_order"}}]
    assert drive(make_proxy(paths, server), encode(batch)) == []


def test_mcp_batch_abandoned_when_server_exits(paths: Paths, server: list[str]) -> None:
    replies: list[Any] = drive(
        make_proxy(paths, server), encode([call(1, "get_silent"), call(2, "refund_order")])
    )
    assert replies[0][0]["error"]["code"] == -32603
    assert replies[0][1]["id"] == 2


def test_mcp_sampling(paths: Paths) -> None:
    sink = MemSink()
    proxy = MCPShadowProxy(["srv"], kill_switch=KillSwitch(paths.kill), audit_sink=sink)
    child, client = io.BytesIO(), io.BytesIO()
    proxy._child_stdin = child
    sample = req(5, "sampling/createMessage", maxTokens=10)
    proxy._handle_server_message(sample, client)
    assert json.loads(client.getvalue()) == sample
    assert sink.rows[-1]["outcome"] == "sampling_observed"

    proxy.mode = "live"
    proxy._handle_server_message(sample, client)
    assert len(sink.rows) == 2
    assert sink.rows[-1]["outcome"] == "sampling_observed"
    assert sink.rows[-1]["harness_mode"] == "live"

    proxy.kill_switch.trip("halt")
    client2 = io.BytesIO()
    proxy._handle_server_message(sample, client2)
    assert client2.getvalue() == b""
    error = json.loads(child.getvalue())
    assert error["id"] == 5
    assert error["error"]["code"] == -32001
    assert sink.rows[-1]["outcome"] == "kill_blocked"

    proxy._handle_server_message({"jsonrpc": "2.0", "method": "sampling/createMessage"}, client2)
    proxy._handle_server_message([sample], client2)
    assert client2.getvalue() == b""
    note = {"jsonrpc": "2.0", "method": "notifications/progress"}
    proxy._handle_server_message([sample, note], client2)
    assert json.loads(client2.getvalue()) == [note]


def test_mcp_sampling_end_to_end(paths: Paths) -> None:
    script = paths.root / "sampler.py"
    script.write_text(
        "import json, sys\n"
        "print(json.dumps({'jsonrpc':'2.0','id':'s1','method':'sampling/createMessage',"
        "'params':{}}), flush=True)\n"
        "reply = json.loads(sys.stdin.readline())\n"
        "print(json.dumps({'jsonrpc':'2.0','method':'notifications/got','params':reply}),"
        " flush=True)\n"
    )
    KillSwitch(paths.kill).trip("halt")
    proxy = MCPShadowProxy([sys.executable, str(script)], audit_path=paths.audit)
    r, w = os.pipe()
    out = io.BytesIO()
    with os.fdopen(r, "rb") as stdin:
        try:
            assert proxy.run(stdin, out) == 0
        finally:
            with contextlib.suppress(OSError):
                os.close(w)
    got = json.loads(out.getvalue())
    assert got["params"]["error"]["code"] == -32001
