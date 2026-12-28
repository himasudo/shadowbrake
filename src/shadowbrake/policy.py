"""Deterministic policy engine for agent tool calls."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import dataclasses
import datetime as dt
import enum
import hashlib
import inspect
import json
import math
import numbers
import os
import re
import threading
import uuid
from collections import deque
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePath
from typing import Any, TypeVar

from ._serialize import MAX_DEPTH, json_safe
from .backends import (
    FileSpendLedgerBackend,
    SpendLedgerBackend,
    _LedgerError,
    _MemorySpendLedger,
)
from .errors import ConfigurationError
from .redaction import PII_PATTERNS, find_sensitive, iter_strings, redact

__all__ = ["PII_PATTERNS", "Policy", "PolicyDecision", "PolicyEngine", "ToolPolicy"]

_EPSILON = 1e-12
_redact = redact
_EngineT = TypeVar("_EngineT", bound="PolicyEngine")


@dataclass
class PolicyDecision:
    """Outcome of a policy evaluation."""

    allowed: bool
    reasons: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "reasons": list(self.reasons), "rules": list(self.rules)}


@dataclass
class ToolPolicy:
    """Per-tool overrides for PolicyEngine.

    cost_usd and shadow_result are used by the MCP proxy, where tools are not
    decorated in Python.
    """

    max_calls: int | None = None
    max_identical_repeats: int | None = None
    allow_args: dict[str, list[Any]] | None = None
    deny_args: dict[str, list[Any]] | None = None
    validators: list[Callable[..., Any]] = field(default_factory=list)
    block_pii: bool | None = None
    cost_usd: float | Callable[..., float] | None = None
    shadow_result: Any = None

    def __post_init__(self) -> None:
        _check_limit("max_calls", self.max_calls)
        _check_limit("max_identical_repeats", self.max_identical_repeats)
        if not callable(self.cost_usd):
            _check_limit("cost_usd", self.cost_usd)


def _fingerprint(tool: str, named: dict[str, Any]) -> str:
    return json.dumps(
        {"tool": tool, "arguments": json_safe(named)}, sort_keys=True, separators=(",", ":")
    )


def _signature(fn: Callable[..., Any]) -> inspect.Signature | None:
    try:
        return inspect.signature(fn)
    except (TypeError, ValueError):
        return None


def _bind(
    sig: inspect.Signature | None, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> dict[str, Any]:
    if sig is not None:
        try:
            bound = sig.bind_partial(*args, **kwargs)
        except TypeError:
            pass
        else:
            bound.apply_defaults()
            data: dict[str, Any] = {}
            first = next(iter(sig.parameters), None)
            for key, value in bound.arguments.items():
                if sig.parameters[key].kind is inspect.Parameter.VAR_KEYWORD:
                    data.update(value)
                elif not (key == first and key in ("self", "cls")):
                    data[key] = value
            return data
    merged = {f"arg{i}": v for i, v in enumerate(args)}
    merged.update(kwargs)
    return merged


def _bound_arguments(
    fn: Callable[..., Any] | None, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> dict[str, Any]:
    return _bind(_signature(fn) if fn is not None else None, args, kwargs)


def _reject_awaitable(result: Any, message: str) -> None:
    if inspect.isawaitable(result):
        close = getattr(result, "close", None)
        if callable(close):
            close()
        raise TypeError(message)


def _check_limit(name: str, value: float | None) -> None:
    if value is None:
        return
    ok = False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        with contextlib.suppress(OverflowError):
            ok = math.isfinite(value) and value >= 0
    if not ok:
        raise ConfigurationError(f"{name} must be a non-negative finite number, got {value!r}")


def _today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def _compile_patterns(
    patterns: Mapping[str, str] | list[str] | None,
) -> list[tuple[str, re.Pattern[str]]]:
    if not patterns:
        return []
    items = patterns.items() if isinstance(patterns, Mapping) else ((p, p) for p in patterns)
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for label, source in items:
        try:
            compiled.append((str(label), re.compile(source)))
        except (re.error, TypeError) as exc:
            raise ConfigurationError(f"invalid blocked pattern {label!r}: {exc}") from exc
    return compiled


def _new_run_id() -> str:
    return uuid.uuid4().hex[:12]


@dataclass
class _RunState:
    """Per-run counters for one scoped run."""

    run_id: str = field(default_factory=_new_run_id)
    calls: dict[str, int] = field(default_factory=dict)
    identical: dict[str, int] = field(default_factory=dict)
    run_spend_usd: float = 0.0
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)


def _same(a: Any, b: Any) -> bool:
    """Equality that never treats a bool as equal to a number."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a is b
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return type(a) is type(b) and len(a) == len(b) and all(map(_same, a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    return bool(a == b)


def _contains(values: Any, candidate: Any) -> bool:
    return any(_same(candidate, value) for value in values)


def _key_name(key: Any) -> Any:
    return key.value if isinstance(key, enum.Enum) else key


_LEAF_TYPES = (
    str,
    bytes,
    bytearray,
    memoryview,
    numbers.Number,
    type(None),
    enum.Enum,
    dt.date,
    dt.time,
    dt.timedelta,
    uuid.UUID,
    PurePath,
    re.Pattern,
)


def _children(value: Any) -> tuple[list[tuple[Any, Any]], list[Any]]:
    """Return (named fields, positional items) of a container or object."""
    if isinstance(value, Mapping):
        return list(value.items()), []
    if isinstance(value, tuple) and hasattr(value, "_asdict"):
        return list(value._asdict().items()), []
    if isinstance(value, (list, tuple, set, frozenset, deque)):
        return [], list(value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return [(f.name, getattr(value, f.name, None)) for f in dataclasses.fields(value)], []
    if isinstance(value, type) or inspect.isroutine(value) or inspect.ismodule(value):
        return [], []
    state = getattr(value, "__dict__", None)
    fields: list[tuple[Any, Any]] = list(state.items()) if isinstance(state, dict) else []
    seen_names = {k for k, _ in fields}
    for klass in type(value).__mro__:
        slots = klass.__dict__.get("__slots__", ())
        for slot in (slots,) if isinstance(slots, str) else slots:
            if (
                slot not in ("__dict__", "__weakref__")
                and slot not in seen_names
                and hasattr(value, slot)
            ):
                fields.append((slot, getattr(value, slot)))
                seen_names.add(slot)
    return fields, []


def _find_denied(named: dict[str, Any], deny: Mapping[str, Any]) -> Iterator[tuple[str, Any]]:
    """Yield (key, value) for every denylisted field anywhere inside named."""
    stack: list[tuple[Any, int]] = [(named, 0)]
    seen: set[int] = set()
    while stack:
        node, depth = stack.pop()
        if isinstance(node, _LEAF_TYPES) or id(node) in seen:
            continue
        seen.add(id(node))
        fields, items = _children(node)
        if depth >= MAX_DEPTH and (fields or items):
            raise ValueError("arguments nested too deeply to inspect")
        for key, value in fields:
            name = _key_name(key)
            if isinstance(name, str) and name in deny:
                denied = deny[name]
                candidates = [value]
                if isinstance(value, (list, tuple, set, frozenset)):
                    candidates.extend(value)
                if any(_contains(denied, c) for c in candidates):
                    yield name, value
            stack.append((value, depth + 1))
        stack.extend((item, depth + 1) for item in items)


def _resolve_cost(
    cost_fn: Callable[..., Any],
    sig: inspect.Signature | None,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> float:
    """Call a dynamic cost function and validate its result."""
    cost_sig = _signature(cost_fn)
    bound: dict[str, Any] | None = None
    if sig is not None:
        with contextlib.suppress(TypeError):
            b = sig.bind(*args, **kwargs)
            b.apply_defaults()
            bound = dict(b.arguments)
            for key, param in sig.parameters.items():
                if param.kind is inspect.Parameter.VAR_KEYWORD:
                    bound.update(bound.pop(key))
    elif not args:
        bound = dict(kwargs)
    result: Any
    if bound is not None and cost_sig is not None and _accepts_named(cost_sig, bound):
        positional: list[Any] = []
        keywords: dict[str, Any] = {}
        for key, param in cost_sig.parameters.items():
            if param.kind is inspect.Parameter.VAR_KEYWORD:
                keywords.update({k: v for k, v in bound.items() if k not in cost_sig.parameters})
            elif key in bound:
                if param.kind is inspect.Parameter.POSITIONAL_ONLY:
                    positional.append(bound[key])
                else:
                    keywords[key] = bound[key]
        result = cost_fn(*positional, **keywords)
    else:
        result = cost_fn(*args, **kwargs)
    _reject_awaitable(result, "cost_usd callable must be synchronous")
    if result is None:
        raise ConfigurationError("cost_usd callable returned None")
    _check_limit("cost_usd", result)
    return float(result)


def _accepts_named(cost_sig: inspect.Signature, bound: dict[str, Any]) -> bool:
    params = cost_sig.parameters
    if not params:
        return False
    for key, param in params.items():
        if param.kind is inspect.Parameter.VAR_POSITIONAL:
            return False
        if param.kind is inspect.Parameter.VAR_KEYWORD or key in bound:
            continue
        if param.default is inspect.Parameter.empty:
            return False
    return True


def _validator_verdict(vname: str, result: Any, decision: PolicyDecision) -> None:
    if result is False:
        decision.reasons.append(f"custom validator {vname} rejected the call")
        decision.rules.append("validator")
    elif isinstance(result, str) and result:
        decision.reasons.append(result)
        decision.rules.append("validator")


def _approval_verdict(verdict: Any, decision: PolicyDecision) -> None:
    if verdict is False:
        decision.reasons.append("approval hook denied the write")
        decision.rules.append("approval")


class PolicyEngine:
    """Evaluate tool calls against deterministic limits.

    Per-run counters live in a ContextVar-scoped run state. Outside a scoped
    run (see Harness.run) every caller shares one default run. Daily spend is
    kept in a SpendLedgerBackend: a local file by default, or any custom
    backend passed as spend_ledger.

    on_write_attempt is consulted for writes in shadow and enforce mode and is
    bypassed in live mode.
    """

    def __init__(
        self,
        *,
        max_calls_per_tool: int | None = None,
        max_identical_repeats: int | None = None,
        spend_ceiling_usd: float | None = None,
        daily_spend_ceiling_usd: float | None = None,
        block_pii: bool = False,
        on_write_attempt: Callable[..., Any] | None = None,
        tool_policies: dict[str, ToolPolicy] | None = None,
        daily_ledger_path: str | Path | None = None,
        validators: list[Callable[..., Any]] | None = None,
        allow_args: dict[str, list[Any]] | None = None,
        deny_args: dict[str, list[Any]] | None = None,
        blocked_patterns: Mapping[str, str] | list[str] | None = None,
        default_cost_usd: float = 0.0,
        spend_ledger: SpendLedgerBackend | None = None,
    ) -> None:
        _check_limit("max_calls_per_tool", max_calls_per_tool)
        _check_limit("max_identical_repeats", max_identical_repeats)
        _check_limit("spend_ceiling_usd", spend_ceiling_usd)
        _check_limit("daily_spend_ceiling_usd", daily_spend_ceiling_usd)
        _check_limit("default_cost_usd", default_cost_usd)
        if spend_ledger is not None and daily_ledger_path is not None:
            raise ConfigurationError("pass only one of daily_ledger_path and spend_ledger")
        self.max_calls_per_tool = max_calls_per_tool
        self.max_identical_repeats = max_identical_repeats
        self.spend_ceiling_usd = spend_ceiling_usd
        self.daily_spend_ceiling_usd = daily_spend_ceiling_usd
        self.block_pii = block_pii
        self.on_write_attempt = on_write_attempt
        self.tool_policies = dict(tool_policies or {})
        self._daily_ledger_path: Path | None = None
        self._ledger: SpendLedgerBackend = _MemorySpendLedger()
        if spend_ledger is not None:
            self.spend_ledger = spend_ledger
        else:
            self.daily_ledger_path = Path(daily_ledger_path) if daily_ledger_path else None
        self.validators = list(validators or [])
        self.allow_args = allow_args
        self.deny_args = deny_args
        self.blocked_patterns = _compile_patterns(blocked_patterns)
        self.default_cost_usd = float(default_cost_usd or 0.0)
        # Deployment settings carried by a policy file and consumed by the MCP proxy.
        self.mode: str | None = None
        self.write_tools: list[str] = []
        self.read_tools: list[str] = []
        self.block_reads_on_kill = False
        self.redact_audit = True
        self._lock = threading.RLock()
        self._default_run = _RunState()
        self._run: contextvars.ContextVar[_RunState | None] = contextvars.ContextVar(
            f"shadowbrake_run_{id(self):x}", default=None
        )

    @property
    def daily_ledger_path(self) -> Path | None:
        return self._daily_ledger_path

    @daily_ledger_path.setter
    def daily_ledger_path(self, path: str | Path | None) -> None:
        self._daily_ledger_path = Path(path) if path else None
        self._ledger = (
            FileSpendLedgerBackend(self._daily_ledger_path)
            if self._daily_ledger_path is not None
            else _MemorySpendLedger()
        )

    @property
    def spend_ledger(self) -> SpendLedgerBackend:
        """The backend holding daily spend."""
        return self._ledger

    @spend_ledger.setter
    def spend_ledger(self, backend: SpendLedgerBackend) -> None:
        if not isinstance(backend, SpendLedgerBackend):
            raise ConfigurationError("spend_ledger must implement SpendLedgerBackend")
        self._ledger = backend
        self._daily_ledger_path = (
            backend.path if isinstance(backend, FileSpendLedgerBackend) else None
        )

    @property
    def _state(self) -> _RunState:
        scoped = self._run.get()
        return scoped if scoped is not None else self._default_run

    @property
    def _calls(self) -> dict[str, int]:
        return self._state.calls

    @property
    def _identical(self) -> dict[str, int]:
        return self._state.identical

    @property
    def run_spend_usd(self) -> float:
        """Spend charged to the current run."""
        return self._state.run_spend_usd

    @run_spend_usd.setter
    def run_spend_usd(self, value: float) -> None:
        self._state.run_spend_usd = value

    @classmethod
    def from_dict(
        cls: type[_EngineT],
        data: Mapping[str, Any],
        *,
        base_dir: str | os.PathLike[str] | None = None,
    ) -> _EngineT:
        """Build a policy from a parsed JSON policy document."""
        from ._config import build_policy

        return build_policy(cls, data, Path(base_dir) if base_dir is not None else None)

    @classmethod
    def from_json_file(cls: type[_EngineT], path: str | os.PathLike[str]) -> _EngineT:
        """Load a policy from a JSON file. Raises ConfigurationError on invalid input."""
        from ._config import load_policy

        return load_policy(cls, Path(path))

    def reset_run(self, run_id: str | None = None) -> str:
        """Start a fresh run in the current context and return its run_id.

        Inside a scoped run only that context's run state is replaced.
        Otherwise the default run state is reset.
        """
        state = _RunState(run_id=run_id or _new_run_id())
        with self._lock:
            if self._run.get() is not None:
                self._run.set(state)
            else:
                self._default_run = state
        return state.run_id

    def _tool_policy(self, tool: str) -> ToolPolicy:
        return self.tool_policies.get(tool) or ToolPolicy()

    def cost_for(self, tool: str, arguments: dict[str, Any] | None = None) -> float:
        """Return the configured per-call cost for tool."""
        cost = self._tool_policy(tool).cost_usd
        if callable(cost):
            return _resolve_cost(cost, None, (), dict(arguments or {}))
        return float(cost) if cost is not None else self.default_cost_usd

    def _daily_spend(self) -> float:
        try:
            value = self._ledger.current_spend(_today())
            _check_limit("daily spend", value)
            return float(value)
        except _LedgerError:
            raise
        except Exception as exc:
            raise _LedgerError(f"daily ledger unreadable: {exc}") from exc

    def _charge_daily(self, cost: float, ceiling: float | None) -> bool:
        try:
            return bool(self._ledger.reserve(_today(), cost, ceiling))
        except _LedgerError:
            raise
        except Exception as exc:
            raise _LedgerError(f"daily ledger update failed: {exc}") from exc

    def record_spend(self, cost_usd: float, *, counts_toward_daily: bool) -> None:
        """Add cost_usd to the run total and optionally the daily ledger."""
        _check_limit("cost_usd", cost_usd)
        cost = float(cost_usd or 0.0)
        if counts_toward_daily and cost and not self._charge_daily(cost, None):
            raise _LedgerError("daily ledger refused the charge")
        state = self._state
        with state.lock:
            state.run_spend_usd += cost

    def _run_violation(self, cost: float, state: _RunState) -> list[tuple[str, str]]:
        projected = state.run_spend_usd + cost
        if self.spend_ceiling_usd is not None and projected > self.spend_ceiling_usd + _EPSILON:
            return [
                (
                    "spend_ceiling",
                    f"run spend ceiling exceeded: projected ${projected:.4f} "
                    f"> ceiling ${self.spend_ceiling_usd:.4f}",
                )
            ]
        return []

    def _daily_violation(self, cost: float) -> list[tuple[str, str]]:
        if self.daily_spend_ceiling_usd is None:
            return []
        try:
            daily_projected = self._daily_spend() + cost
        except _LedgerError as exc:
            return [("daily_spend_ceiling", str(exc))]
        # Shadow estimates do not hit the daily ledger, but a projected breach still blocks.
        if daily_projected > self.daily_spend_ceiling_usd + _EPSILON:
            return [
                (
                    "daily_spend_ceiling",
                    f"daily spend ceiling exceeded: projected ${daily_projected:.4f} "
                    f"> ceiling ${self.daily_spend_ceiling_usd:.4f}",
                )
            ]
        return []

    def evaluate(
        self,
        *,
        tool: str,
        tool_mode: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        cost_usd: float,
        fn: Callable[..., Any] | None = None,
        harness_mode: str = "shadow",
        run_id: str | None = None,
    ) -> PolicyDecision:
        """Count this attempt and evaluate every configured rule."""
        return self._evaluate_named(
            tool=tool,
            tool_mode=tool_mode,
            named=_bound_arguments(fn, args, kwargs),
            cost_usd=cost_usd,
            harness_mode=harness_mode,
            run_id=run_id,
        )

    def _check_rules(
        self, tool: str, named: dict[str, Any], cost_usd: float, safe: dict[str, Any] | None
    ) -> PolicyDecision:
        reasons: list[str] = []
        rules: list[str] = []
        tp = self._tool_policy(tool)
        _check_limit("cost_usd", cost_usd)
        cost = float(cost_usd or 0.0)
        if safe is None:
            safe = json_safe(named)
        fp = hashlib.sha256(
            json.dumps([tool, safe], sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        state = self._state
        with state.lock:
            # Count this attempt before deciding, so a loop cannot slip past the cap.
            calls = state.calls[tool] = state.calls.get(tool, 0) + 1
            repeats = state.identical[fp] = state.identical.get(fp, 0) + 1
            spend = self._run_violation(cost, state)
        spend += self._daily_violation(cost)

        max_calls = tp.max_calls if tp.max_calls is not None else self.max_calls_per_tool
        if max_calls is not None and calls > max_calls:
            reasons.append(f"tool {tool!r} exceeded max calls per run ({max_calls})")
            rules.append("max_calls")

        repeat_cap = (
            tp.max_identical_repeats
            if tp.max_identical_repeats is not None
            else self.max_identical_repeats
        )
        if repeat_cap is not None and repeats > repeat_cap:
            reasons.append(
                f"retry loop: identical arguments to {tool!r} repeated {repeats} times "
                f"(cap {repeat_cap})"
            )
            rules.append("retry_loop")

        for rule, reason in spend:
            reasons.append(reason)
            rules.append(rule)

        allow = tp.allow_args if tp.allow_args is not None else self.allow_args
        deny = tp.deny_args if tp.deny_args is not None else self.deny_args
        for key, allowed_values in (allow or {}).items():
            if key not in named:
                reasons.append(f"argument {key!r} required by the allowlist is missing")
                rules.append("allowlist")
                continue
            try:
                ok = _contains(allowed_values, named[key])
            except Exception:
                ok = False
            if not ok:
                reasons.append(f"argument {key!r}={safe.get(key)!r} is not in the allowlist")
                rules.append("allowlist")
        if deny:
            try:
                hits = dict(_find_denied(named, deny))
            except Exception:
                hits = {key: safe.get(key) for key in deny}
            for key, value in hits.items():
                reasons.append(f"argument {key!r}={json_safe(value)!r} is denylisted")
                rules.append("denylist")

        block_pii = self.block_pii if tp.block_pii is None else tp.block_pii
        if block_pii:
            label = find_sensitive(safe)
            if label is not None:
                reasons.append(f"argument contains blocked {label} pattern")
                rules.append("pii")

        if self.blocked_patterns:
            blob = "\n".join(iter_strings(safe))
            for name, pattern in self.blocked_patterns:
                if pattern.search(blob):
                    reasons.append(f"argument matches blocked pattern {name!r}")
                    rules.append("blocked_pattern")
                    break
        return PolicyDecision(allowed=not reasons, reasons=reasons, rules=rules)

    def _validators_for(self, tool: str) -> list[Callable[..., Any]]:
        return [*self.validators, *self._tool_policy(tool).validators]

    def _approval_event(
        self,
        decision: PolicyDecision,
        tool: str,
        tool_mode: str,
        named: dict[str, Any],
        cost_usd: float,
        harness_mode: str,
        run_id: str | None,
    ) -> dict[str, Any] | None:
        if (
            tool_mode != "write"
            or self.on_write_attempt is None
            or decision.reasons
            or harness_mode == "live"
        ):
            return None
        return {
            "tool": tool,
            "tool_mode": tool_mode,
            "harness_mode": harness_mode,
            "arguments": dict(named),
            "cost_usd": cost_usd,
            "run_id": run_id,
        }

    def _evaluate_named(
        self,
        *,
        tool: str,
        tool_mode: str,
        named: dict[str, Any],
        cost_usd: float,
        harness_mode: str,
        run_id: str | None,
        safe: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        decision = self._check_rules(tool, named, cost_usd, safe)
        for validator in self._validators_for(tool):
            vname = getattr(validator, "__name__", "validator")
            try:
                result = validator(tool, dict(named))
            except Exception as exc:
                decision.reasons.append(f"custom validator {vname} failed: {type(exc).__name__}")
                decision.rules.append("validator")
                continue
            _reject_awaitable(
                result,
                "policy validators must be synchronous for sync tools; "
                "async validators are supported only on async tools",
            )
            _validator_verdict(vname, result, decision)

        event = self._approval_event(
            decision, tool, tool_mode, named, cost_usd, harness_mode, run_id
        )
        if event is not None and self.on_write_attempt is not None:
            try:
                verdict = self.on_write_attempt(event)
            except Exception as exc:
                decision.reasons.append(f"approval hook failed: {type(exc).__name__}")
                decision.rules.append("approval")
            else:
                _reject_awaitable(
                    verdict,
                    "on_write_attempt must be synchronous for sync tools; "
                    "async approval hooks are supported only on async tools",
                )
                _approval_verdict(verdict, decision)
        decision.allowed = not decision.reasons
        return decision

    async def _evaluate_named_async(
        self,
        *,
        tool: str,
        tool_mode: str,
        named: dict[str, Any],
        cost_usd: float,
        harness_mode: str,
        run_id: str | None,
        safe: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        decision = await asyncio.to_thread(self._check_rules, tool, named, cost_usd, safe)
        for validator in self._validators_for(tool):
            vname = getattr(validator, "__name__", "validator")
            try:
                result = await _call_hook(validator, tool, dict(named))
            except Exception as exc:
                decision.reasons.append(f"custom validator {vname} failed: {type(exc).__name__}")
                decision.rules.append("validator")
                continue
            _validator_verdict(vname, result, decision)

        event = self._approval_event(
            decision, tool, tool_mode, named, cost_usd, harness_mode, run_id
        )
        if event is not None and self.on_write_attempt is not None:
            try:
                verdict = await _call_hook(self.on_write_attempt, event)
            except Exception as exc:
                decision.reasons.append(f"approval hook failed: {type(exc).__name__}")
                decision.rules.append("approval")
            else:
                _approval_verdict(verdict, decision)
        decision.allowed = not decision.reasons
        return decision

    def _reserve(
        self, decision: PolicyDecision, cost_usd: float, *, counts_toward_daily: bool
    ) -> PolicyDecision:
        """Atomically recheck spend limits and charge an allowed call."""
        if not decision.allowed:
            return decision
        cost = float(cost_usd or 0.0)
        state = self._state
        with state.lock:
            spend = self._run_violation(cost, state)
            reserved = not spend
            if reserved:
                state.run_spend_usd += cost

        def rollback() -> None:
            if reserved and cost:
                with state.lock:
                    state.run_spend_usd = max(0.0, state.run_spend_usd - cost)

        charge = counts_toward_daily and cost > 0
        if spend or not charge:
            daily = self._daily_violation(cost)
            if daily:
                rollback()
            spend += daily
        else:
            try:
                if not self._charge_daily(cost, self.daily_spend_ceiling_usd):
                    rollback()
                    spend = self._daily_violation(cost) or [
                        ("daily_spend_ceiling", "daily spend ceiling exceeded")
                    ]
            except _LedgerError as exc:
                rollback()
                rule = (
                    "daily_spend_ceiling"
                    if self.daily_spend_ceiling_usd is not None
                    else "daily_ledger"
                )
                return PolicyDecision(allowed=False, reasons=[str(exc)], rules=[rule])
        if spend:
            return PolicyDecision(
                allowed=False,
                reasons=[reason for _, reason in spend],
                rules=[rule for rule, _ in spend],
            )
        return decision


async def _call_hook(hook: Callable[..., Any], *args: Any) -> Any:
    """Run a sync or async validator or approval hook."""
    result = hook(*args)
    if inspect.isawaitable(result):
        return await result
    return result


class Policy(PolicyEngine):
    """A PolicyEngine that can be loaded with Policy.from_json_file(path)."""
