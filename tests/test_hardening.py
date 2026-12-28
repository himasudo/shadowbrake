from __future__ import annotations

import asyncio
import contextlib
import copy
import dataclasses
import datetime as dt
import enum
import functools
import inspect
import json
import threading
import uuid
from collections import deque, namedtuple
from collections.abc import AsyncIterator, Iterator
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from shadowbrake import (
    AuditLog,
    AuditLogError,
    ConfigurationError,
    KillSwitch,
    KillSwitchActiveError,
    PolicyEngine,
    PolicyViolationError,
    ToolPolicy,
    burn_in_report,
    policy,
    redact,
    verify_chain,
)
from shadowbrake._serialize import MAX_DEPTH
from shadowbrake.audit import format_report_markdown, iter_records, json_safe
from shadowbrake.policy import _bound_arguments, _fingerprint
from shadowbrake.redaction import find_pii, is_sensitive_key

from .conftest import Paths, shadow_of


class Color(enum.Enum):
    RED = "red"


class Level(enum.IntEnum):
    HIGH = 3


@dataclasses.dataclass
class Order:
    id: uuid.UUID
    total: Decimal
    api_key: str = "plain-secret-value"


class Plain:
    def __init__(self, password: str) -> None:
        self.password = password


class Slotted:
    __slots__ = ("token",)

    def __init__(self) -> None:
        self.token = "slot-secret"


class OneSlot:
    __slots__ = "value"

    def __init__(self) -> None:
        self.value = 1


class Empty:
    pass


class BadRepr:
    def __repr__(self) -> str:
        raise RuntimeError("nope")


class AddrRepr:
    def __repr__(self) -> str:
        return f"<AddrRepr at {hex(id(self))}>"


Point = namedtuple("Point", "x y")

SAMPLES: list[Any] = [
    dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc),
    dt.date(2026, 1, 2),
    dt.time(3, 4),
    dt.timedelta(seconds=90),
    Decimal("12.50"),
    uuid.UUID(int=7),
    Path("/tmp/x"),
    b"bytes",
    bytearray(b"\xff\x00"),
    memoryview(b"mv"),
    {3, 1, 2},
    frozenset({"b", "a"}),
    Order(uuid.UUID(int=1), Decimal("9.99")),
    Color.RED,
    Level.HIGH,
    Plain("pw"),
    Slotted(),
    OneSlot(),
    Empty(),
    BadRepr(),
    AddrRepr(),
    Point(1, 2),
    deque([1, 2]),
    Fraction(1, 2),
    10**5000,
    {1: "a", "1": "b"},
    {Color.RED: 1, 10**5000: 2},
]


@pytest.mark.parametrize("value", SAMPLES, ids=lambda v: type(v).__name__)
def test_arbitrary_arguments_round_trip(paths: Paths, value: Any) -> None:
    h = paths.harness(policy=PolicyEngine(max_identical_repeats=1))
    tool = h.tool(mode="write", name="t")(lambda arg: arg)
    shadow_of(tool(value))
    with pytest.raises(PolicyViolationError, match="retry loop"):
        tool(value)
    assert verify_chain(paths.audit)["ok"] is True
    json.dumps(json_safe(value))


def test_serialization_shapes() -> None:
    assert json_safe(dt.date(2026, 1, 2)) == "2026-01-02"
    assert json_safe(Decimal("1.10")) == "1.10"
    assert json_safe(Level.HIGH) == 3
    assert type(json_safe(Level.HIGH)) is int
    assert json_safe(Point(1, 2)) == {"x": 1, "y": 2}
    assert json_safe(Order(uuid.UUID(int=1), Decimal(2)))["total"] == "2"
    assert json_safe(b"\xff") == "0xff"
    assert json_safe(AddrRepr()) == "<AddrRepr>"
    assert "BadRepr" in json_safe(BadRepr())
    assert json_safe(OneSlot())["value"] == 1
    assert _fingerprint("t", {"o": Empty()}) == _fingerprint("t", {"o": Empty()})
    assert len(json_safe({1: "a", "1": "b"})) == 2


def test_key_collisions_and_bad_keys() -> None:
    class K:
        def __init__(self, text: str) -> None:
            self.text = text

        def __str__(self) -> str:
            return self.text

    class Broken:
        def __str__(self) -> str:
            raise ValueError

    out = json_safe({"x": 0, "K:x": 1, K("x"): 2, Broken(): 3})
    assert len(out) == 4
    assert any(k.endswith("Broken") for k in out)


def test_cycles_depth_and_hostile_containers() -> None:
    loop: list[Any] = []
    loop.append(loop)
    assert json_safe(loop) == ["<cycle>"]
    deep: Any = "leaf"
    for _ in range(MAX_DEPTH + 5):
        deep = [deep]
    assert "<max-depth>" in json.dumps(json_safe(deep))

    class Hostile(dict[str, Any]):
        def items(self) -> Any:
            raise RuntimeError

    assert "unserializable" in json_safe(Hostile())


def test_custom_str_subclass() -> None:
    class S(str):
        pass

    assert type(json_safe(S("a"))) is str
    assert json_safe({S("k"): 1}) == {"k": 1}


SECRETS = [
    "sk_live_" + "a1B2c3D4e5F6g7H8",
    "sk_test_" + "a1B2c3D4e5F6g7H8",
    "whsec_" + "a1B2c3D4e5F6",
    "ghp_" + "a" * 36,
    "github_pat_" + "b" * 30,
    "AKIA" + "ABCDEFGHIJKLMNOP",
    "xoxb-" + "1234567890ab",
    "AIza" + "c" * 35,
    "4111 1111 1111 1111",
    "123-45-6789",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "Bearer abcdefghijklmnopqrstuvwxyz",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----",
]


@pytest.mark.parametrize("secret", SECRETS)
def test_secret_patterns(secret: str) -> None:
    payload = {"outer": [{"inner": (f"value {secret} end",)}]}
    before = copy.deepcopy(payload)
    masked = json.dumps(redact(payload))
    assert payload == before
    assert secret not in masked
    assert "MIIBOgIBAAJBAK" not in masked
    assert "[REDACTED:" in masked
    assert find_pii(payload) is not None


@pytest.mark.parametrize(
    "key",
    [
        "api_key",
        "apiKey",
        "Authorization",
        "password",
        "token",
        "secret",
        "client_secret",
        "X-Api-Key",
    ],
)
def test_sensitive_keys(key: str) -> None:
    payload = {"headers": [{key: "hunter2"}]}
    assert redact(payload) == {"headers": [{key: "[REDACTED:secret]"}]}
    assert payload["headers"][0][key] == "hunter2"


def test_redaction_of_objects_and_inline() -> None:
    order = Order(uuid.UUID(int=1), Decimal(1))
    assert redact(order)["api_key"] == "[REDACTED:secret]"
    assert order.api_key == "plain-secret-value"
    assert redact(Plain("pw"))["password"] == "[REDACTED:secret]"
    assert redact(Slotted())["token"] == "[REDACTED:secret]"
    assert "hunter2" not in redact("login password=hunter2 ok")
    assert redact({"token": None, "max_tokens": 100}) == {"token": None, "max_tokens": 100}
    assert redact("ts 1700000000001") == "ts 1700000000001"
    assert not is_sensitive_key("order_id")


def test_audit_redacts_by_default(paths: Paths) -> None:
    h = paths.harness(policy=PolicyEngine(deny_args={"password": ["hunter2"]}))
    tool = h.tool(mode="write", name="login")(lambda password: password)
    result = shadow_of(tool("other-pass"))
    assert result.arguments["password"] == "other-pass"
    with pytest.raises(PolicyViolationError):
        tool("hunter2")
    log = paths.audit.read_text()
    assert "other-pass" not in log
    assert "[REDACTED:secret]" in log

    raw = paths.harness(redact_audit=False)
    raw.tool(mode="read", name="r")(lambda password: password)("visible")
    assert "visible" in paths.audit.read_text()


def test_nested_and_reentrant_tools(paths: Paths) -> None:
    holder: list[Any] = []

    def validator(tool: str, args: dict[str, Any]) -> bool:
        h = holder[0]
        assert not h.kill_switch.is_active()
        h.audit.read()
        if tool == "outer":
            inner(1)
        return True

    def approve(event: dict[str, Any]) -> bool:
        holder[0].policy.reset_run()
        return True

    engine = PolicyEngine(
        validators=[validator],
        on_write_attempt=approve,
        daily_spend_ceiling_usd=10,
        daily_ledger_path=paths.daily,
    )
    h = paths.harness(mode="enforce", policy=engine)
    holder.append(h)
    inner = h.tool(mode="write", cost_usd=0.1, name="inner")(lambda n: n)
    outer = h.tool(mode="write", cost_usd=0.1, name="outer")(lambda n: inner(n) + 1)
    done: list[int] = []
    worker = threading.Thread(target=lambda: done.append(outer(1)), daemon=True)
    worker.start()
    worker.join(timeout=10)
    assert done == [2]
    assert verify_chain(paths.audit)["ok"] is True


def test_callable_shapes(paths: Paths) -> None:
    h = paths.harness()

    class Service:
        @h.tool(mode="write")
        def method(self, x: int) -> int:
            return x

        @h.tool(mode="write")
        @classmethod
        def create(cls, x: int) -> int:
            return x

        @h.tool(mode="write")
        @staticmethod
        def static(x: int) -> int:
            return x

        @classmethod
        @h.tool(mode="write")
        def below(cls, x: int) -> int:
            return x

        def plain(self, x: int) -> int:
            return x

    svc = Service()
    for fn in (svc.method, Service.create, Service.static, Service.below):
        assert shadow_of(fn(1)).arguments == {"x": 1}
    assert shadow_of(h.tool(mode="write")(svc.plain)(2)).arguments == {"x": 2}

    def add(a: int, b: int = 5, *rest: int, flag: bool = False, **more: Any) -> int:
        return a + b

    part = h.tool(mode="write")(functools.partial(add, 1))
    res = shadow_of(part(2, 3, flag=True, z=9))
    assert res.tool == "add"
    assert res.arguments == {"b": 2, "rest": [3], "flag": True, "z": 9}
    full = h.tool(mode="write")(add)
    assert shadow_of(full(a=1)).arguments == {"a": 1, "b": 5, "rest": [], "flag": False}

    class CallableTool:
        def __call__(self, x: int) -> int:
            return x

    assert shadow_of(h.tool(mode="write")(CallableTool())(4)).tool == "CallableTool"
    assert _bound_arguments(len, (), {}) == {}


def test_async_shapes(paths: Paths) -> None:
    h = paths.harness()

    async def fetch(x: int) -> int:
        return x

    class AsyncObj:
        async def __call__(self, x: int) -> int:
            return x

    class Svc:
        @h.tool(mode="write")
        @classmethod
        async def make(cls, x: int) -> int:
            return x

    partial_tool = h.tool(mode="write")(functools.partial(fetch))
    obj_tool = h.tool(mode="write")(AsyncObj())
    assert inspect.iscoroutinefunction(partial_tool)
    assert inspect.iscoroutinefunction(obj_tool)

    async def run() -> None:
        shadow_of(await partial_tool(1))
        shadow_of(await obj_tool(1))
        assert shadow_of(await Svc.make(1)).arguments == {"x": 1}

    asyncio.run(run())


def test_generators(paths: Paths) -> None:
    h = paths.harness()

    def numbers(n: int) -> Iterator[int]:
        yield from range(n)
        if n < 0:
            raise ValueError

    read = h.tool(mode="read")(numbers)
    assert list(read(3)) == [0, 1, 2]
    gen = read(3)
    next(gen)
    gen.close()  # type: ignore[attr-defined]
    with pytest.raises(ValueError):
        list(read(-1))
    write = h.tool(mode="write")(numbers)
    (only,) = list(write(2))
    shadow_of(only)
    assert [r["outcome"] for r in h.audit] == [
        "executed",
        "executed",
        "error",
        "shadow_intercepted",
    ]


def test_async_generators(paths: Paths) -> None:
    h = paths.harness()

    async def stream(n: int) -> AsyncIterator[int]:
        for i in range(n):
            yield i
        if n < 0:
            raise ValueError

    async def stub(n: int) -> str:
        return "stub"

    read = h.tool(mode="read")(stream)
    write = h.tool(mode="write", shadow_result=stub)(stream)

    async def run() -> None:
        assert [i async for i in read(2)] == [0, 1]
        it = read(3)
        await it.__anext__()
        await it.aclose()  # type: ignore[attr-defined]
        with pytest.raises(ValueError):
            _ = [i async for i in read(-1)]
        stubbed: list[Any] = [i async for i in write(1)]
        assert stubbed == ["stub"]

    asyncio.run(run())
    assert [r["outcome"] for r in h.audit] == [
        "executed",
        "executed",
        "error",
        "shadow_intercepted",
    ]


def test_cancellation_is_audited(paths: Paths) -> None:
    h = paths.harness()

    @h.tool(mode="read")
    async def slow() -> None:
        await asyncio.sleep(10)

    async def run() -> None:
        task = asyncio.create_task(slow())
        await asyncio.sleep(0)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    asyncio.run(run())
    assert h.audit.read()[-1]["error"] == "CancelledError"


def test_shadow_result(paths: Paths) -> None:
    h = paths.harness()
    static: Any = h.tool(mode="write", shadow_result={"ok": True})(dict)
    first = static()
    first["ok"] = False
    assert static() == {"ok": True}
    factory: Any = h.tool(mode="write", shadow_result=lambda oid: {"id": oid})(lambda oid: {})
    assert factory("A") == {"id": "A"}
    none: Any = h.tool(mode="write", shadow_result=None)(lambda: 1)
    assert none() is None
    lock = threading.Lock()
    uncopyable: Any = h.tool(mode="write", shadow_result=lock)(lambda: None)
    assert uncopyable() is lock
    with pytest.raises(ConfigurationError):
        h.tool(mode="write", shadow_result=1, dry_run_return=2)


def test_mode_override(paths: Paths) -> None:
    h = paths.harness(mode="live")
    tool = h.tool(mode="write", name="w")(lambda: "ran")
    with h.shadow_mode():
        assert h.effective_mode == "shadow"
        shadow_of(tool())
        with h.mode_override("enforce"):
            assert tool() == "ran"
        assert h.effective_mode == "shadow"
        other: list[Any] = []
        t = threading.Thread(target=lambda: other.append(tool()))
        t.start()
        t.join()
        assert other == ["ran"]
    restored: str = h.effective_mode
    assert restored == "live"
    with pytest.raises(ConfigurationError), h.mode_override("nope"):  # type: ignore[arg-type]
        pass


def test_mode_override_is_task_local(paths: Paths) -> None:
    h = paths.harness(mode="live")

    @h.tool(mode="write")
    async def w() -> str:
        return "ran"

    async def shadowed() -> Any:
        with h.shadow_mode():
            await asyncio.sleep(0.01)
            return await w()

    async def live() -> Any:
        await asyncio.sleep(0)
        return await w()

    async def run() -> tuple[Any, Any]:
        a, b = await asyncio.gather(shadowed(), live())
        return a, b

    a, b = asyncio.run(run())
    shadow_of(a)
    assert b == "ran"


def test_policy_subclass_override(paths: Paths) -> None:
    class Strict(PolicyEngine):
        def evaluate(self, **kwargs: Any) -> policy.PolicyDecision:
            return policy.PolicyDecision(allowed=False, reasons=["no"], rules=["custom"])

    h = paths.harness(policy=Strict())
    with pytest.raises(PolicyViolationError, match="no"):
        h.tool(mode="read")(lambda: 1)()


@pytest.mark.parametrize("value", ["0", "false", "no", "off", "", "   ", " FALSE "])
def test_env_off_values(paths: Paths, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("SHADOWBRAKE_KILL", value)
    assert not KillSwitch(paths.kill).is_active()


@pytest.mark.parametrize("value", [" 1 ", "True", "stop", "enabled"])
def test_env_on_and_unknown_values(
    paths: Paths, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("SHADOWBRAKE_KILL", value)
    assert KillSwitch(paths.kill).is_active()


def test_kill_switch_filesystem_edges(tmp_path: Path) -> None:
    nested = KillSwitch(tmp_path / "a" / "b" / "kill")
    assert not nested.is_active()
    nested.trip("deep")
    assert nested.status()["reason"] == "deep"

    folder = tmp_path / "dir"
    folder.mkdir()
    assert KillSwitch(folder).status()["reason"] == "kill switch file present"
    blocker = tmp_path / "file"
    blocker.write_text("x")
    broken = KillSwitch(blocker / "kill")
    assert broken.is_active()
    with pytest.raises(OSError):
        broken.trip("x")
    assert broken.status()["programmatic"] is True

    odd = tmp_path / "odd"
    odd.write_text(json.dumps({"reason": 5, "tripped_at": 3}))
    status = KillSwitch(odd).status()
    assert status["reason"] == "kill switch file present"
    assert status["tripped_at"] is None
    with pytest.raises(KillSwitchActiveError):
        KillSwitch(odd).check()


def test_daily_rollover(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    engine = PolicyEngine(daily_spend_ceiling_usd=1.0, daily_ledger_path=paths.daily)
    monkeypatch.setattr(policy, "_today", lambda: "2026-12-28")
    engine.record_spend(1.0, counts_toward_daily=True)
    call: dict[str, Any] = {
        "tool": "t",
        "tool_mode": "write",
        "args": (),
        "kwargs": {},
        "cost_usd": 0.5,
    }
    assert not engine.evaluate(**call).allowed
    monkeypatch.setattr(policy, "_today", lambda: "2026-12-29")
    assert engine.evaluate(**call).allowed


def test_in_memory_daily_ceiling() -> None:
    engine = PolicyEngine(daily_spend_ceiling_usd=1.0)
    engine.record_spend(1.0, counts_toward_daily=True)
    engine.reset_run()
    decision = engine.evaluate(tool="t", tool_mode="write", args=(), kwargs={}, cost_usd=0.1)
    assert decision.rules == ["daily_spend_ceiling"]


def test_unreadable_ledger(paths: Paths) -> None:
    paths.daily.mkdir()
    engine = PolicyEngine(daily_spend_ceiling_usd=1.0, daily_ledger_path=paths.daily)
    decision = engine.evaluate(tool="t", tool_mode="write", args=(), kwargs={}, cost_usd=0.1)
    assert "unreadable" in decision.reasons[0]


def test_policy_edges() -> None:
    with pytest.raises(ConfigurationError):
        PolicyEngine(max_calls_per_tool=True)
    with pytest.raises(ConfigurationError):
        PolicyEngine(spend_ceiling_usd=10**400)
    with pytest.raises(ConfigurationError):
        ToolPolicy(max_calls=-1)
    with pytest.raises(ConfigurationError):
        PolicyEngine(blocked_patterns=["("])

    class Weird:
        def __eq__(self, other: object) -> bool:
            raise TypeError

        __hash__ = object.__hash__

    engine = PolicyEngine(allow_args={"a": [1]}, deny_args={"b": [1]})
    decision = engine.evaluate(
        tool="t", tool_mode="write", args=(), kwargs={"a": Weird(), "b": Weird()}, cost_usd=0
    )
    assert decision.rules == ["allowlist", "denylist"]

    patterned = PolicyEngine(blocked_patterns={"drop": "(?i)drop table"})
    blocked = patterned.evaluate(
        tool="t", tool_mode="read", args=(), kwargs={"q": "DROP TABLE x"}, cost_usd=0
    )
    assert blocked.rules == ["blocked_pattern"]
    assert PolicyEngine(blocked_patterns=["x"]).blocked_patterns


def test_audit_edges(paths: Paths) -> None:
    log = AuditLog(paths.audit)
    log.check_writable()
    with pytest.raises(AuditLogError):
        log.append([1])  # type: ignore[arg-type]
    paths.audit.write_text(json.dumps({"hash": 1, "seq": 1}) + "\n")
    with pytest.raises(AuditLogError):
        log.check_writable()
    assert len(list(iter_records(paths.audit, skip_invalid=True))) == 1
    paths.audit.write_text("bad\nbad\n")
    assert list(iter_records(paths.audit, skip_invalid=True)) == []
    assert burn_in_report(paths.audit)["records"] == 0


def test_markdown_report(paths: Paths) -> None:
    h = paths.harness()
    h.tool(mode="write", cost_usd=0.5, name="pay|now")(lambda: 1)()
    md = format_report_markdown(burn_in_report(paths.audit))
    assert "PASSED" in md
    assert "pay\\|now" in md
    assert "Ready to promote" in md
    AuditLog(paths.audit).append({"tool": "x", "outcome": "error", "cost_usd": 10**400})
    AuditLog(paths.audit).append({"tool": "y", "outcome": ["odd"]})
    md = format_report_markdown(burn_in_report(paths.audit))
    assert "### Blockers" in md
