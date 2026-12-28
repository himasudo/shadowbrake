"""Append-only JSONL audit log with SHA-256 hash chaining."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import threading
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any

from ._io import file_lock, path_lock
from ._serialize import json_safe
from .backends import AuditSink, FileAuditSink
from .errors import AuditLogError, ConfigurationError

__all__ = [
    "GENESIS",
    "AuditLog",
    "burn_in_report",
    "format_report",
    "format_report_markdown",
    "hash_record",
    "iter_records",
    "json_safe",
    "verify_chain",
]

GENESIS = "0" * 64
_TAIL_CHUNK = 4096


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def hash_record(prev_hash: str, payload: dict[str, Any]) -> str:
    """Return the SHA-256 of prev_hash joined with the canonical JSON of payload."""
    body = {k: v for k, v in payload.items() if k != "hash"}
    material = prev_hash + _canonical(body)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _parse_line(raw: bytes, lineno: int) -> dict[str, Any]:
    try:
        record = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise AuditLogError(f"line {lineno}: invalid JSON ({exc})") from exc
    if not isinstance(record, dict):
        raise AuditLogError(f"line {lineno}: record is not a JSON object")
    return record


def _read_tail(fd: int) -> tuple[bytes, bool]:
    """Return the last non-empty line and whether the file lacks a final newline."""
    size = os.fstat(fd).st_size
    if size == 0:
        return b"", False
    offset = size
    buf = b""
    while offset > 0:
        step = min(_TAIL_CHUNK, offset)
        offset -= step
        os.lseek(fd, offset, os.SEEK_SET)
        buf = os.read(fd, step) + buf
        stripped = buf.rstrip()
        idx = stripped.rfind(b"\n")
        if idx != -1:
            return stripped[idx + 1 :].strip(), not buf.endswith(b"\n")
    return buf.strip(), not buf.endswith(b"\n")


@contextlib.contextmanager
def _snapshot(path: Path) -> Iterator[Iterator[tuple[int, bytes]]]:
    """Yield (lineno, raw) for every non-empty line committed when the reader opened."""
    with path.open("rb") as fh:
        fd = fh.fileno()
        with path_lock(path), file_lock(fd, shared=True):
            limit = os.fstat(fd).st_size
        yield _lines(fh, limit)


def _lines(fh: IO[bytes], limit: int) -> Iterator[tuple[int, bytes]]:
    consumed = 0
    lineno = 0
    while consumed < limit:
        raw = fh.readline(limit - consumed)
        if not raw:  # pragma: no cover - file truncated underneath the reader
            return
        consumed += len(raw)
        lineno += 1
        stripped = raw.strip()
        if stripped:
            yield lineno, stripped


def iter_records(
    path: str | os.PathLike[str], *, skip_invalid: bool = False
) -> Iterator[dict[str, Any]]:
    """Stream records from an audit log one line at a time."""
    p = Path(path)
    if not p.exists():
        return
    with _snapshot(p) as lines:
        for lineno, raw in lines:
            try:
                record = _parse_line(raw, lineno)
            except AuditLogError:
                if skip_invalid:
                    continue
                raise
            yield record


def _parse_tail(tail: bytes, path: Path) -> tuple[str, int]:
    try:
        last = json.loads(tail.decode("utf-8"))
        prev = last["hash"]
        seq = last["seq"]
        if not isinstance(prev, str) or type(seq) is not int:
            raise TypeError("malformed hash or seq")
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise AuditLogError(f"cannot append to corrupt audit log {path}: {exc}") from exc
    return prev, seq


class AuditLog:
    """Thread- and process-safe append-only JSONL log.

    Each record links to the previous record's hash. Pass sink= to send
    records to a custom AuditSink instead of a local file. Records sent to a
    custom sink are hash-chained within this process.
    """

    def __init__(
        self, path: str | os.PathLike[str] | None = None, *, sink: AuditSink | None = None
    ) -> None:
        if (path is None) == (sink is None):
            raise ConfigurationError("AuditLog needs exactly one of path or sink")
        if sink is not None and not isinstance(sink, AuditSink):
            raise ConfigurationError("sink must implement AuditSink")
        self.sink = sink
        if isinstance(sink, FileAuditSink):
            path, sink = sink.path, None
        self._custom = sink
        self._prev = GENESIS
        self._seq = 0
        if path is None:
            self.path = Path()
            self._lock = threading.RLock()
        else:
            self.path = Path(path)
            self._lock = path_lock(self.path)

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        """Append event to the log and return the stored record."""
        record: dict[str, Any] = json_safe(event)
        if not isinstance(record, dict):
            raise AuditLogError("audit event must be a mapping")
        record.pop("hash", None)
        if self._custom is not None:
            with self._lock:
                record["seq"] = self._seq + 1
                record.setdefault("ts", datetime.now(timezone.utc).isoformat())
                record["prev_hash"] = self._prev
                record["hash"] = hash_record(self._prev, record)
                try:
                    self._custom.append(record)
                except AuditLogError:
                    raise
                except Exception as exc:
                    raise AuditLogError(f"audit sink failed: {exc}") from exc
                self._seq += 1
                self._prev = record["hash"]
                return record
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(
                self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o600
            )
            try:
                with file_lock(fd):
                    tail, missing_newline = _read_tail(fd)
                    prev, seq = GENESIS, 0
                    if tail:
                        prev, seq = _parse_tail(tail, self.path)
                    record["seq"] = seq + 1
                    record.setdefault("ts", datetime.now(timezone.utc).isoformat())
                    record["prev_hash"] = prev
                    record["hash"] = hash_record(prev, record)
                    line = json.dumps(record, sort_keys=True, default=str) + "\n"
                    data = (("\n" if missing_newline else "") + line).encode("utf-8")
                    view = memoryview(data)
                    while view:
                        written = os.write(fd, view)
                        view = view[written:]
                    os.fsync(fd)
                    return record
            finally:
                os.close(fd)

    def check_writable(self) -> None:
        """Raise AuditLogError if the log cannot currently be appended to."""
        if self._custom is not None:
            try:
                self._custom.check_writable()
            except AuditLogError:
                raise
            except Exception as exc:
                raise AuditLogError(f"audit sink unavailable: {exc}") from exc
            return
        if not self.path.exists():
            return
        with self._lock:
            fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
            try:
                with file_lock(fd, shared=True):
                    tail, _ = _read_tail(fd)
            finally:
                os.close(fd)
        if tail:
            _parse_tail(tail, self.path)

    def __iter__(self) -> Iterator[dict[str, Any]]:
        if self._custom is not None:
            if isinstance(self._custom, Iterable):
                return iter(self._custom)
            raise AuditLogError("custom audit sink cannot be read back")
        return iter_records(self.path)

    def read(self) -> list[dict[str, Any]]:
        """Return every record in the log. Iterate the log to stream large files."""
        return list(self)


class _Chain:
    def __init__(self) -> None:
        self.prev = GENESIS
        self.count = 0
        self.failure: dict[str, Any] | None = None

    def _fail(self, error: str, seq: Any = None, *, with_seq: bool = True) -> None:
        self.failure = {"ok": False, "records": self.count, "error": error}
        if with_seq:
            self.failure["seq"] = seq

    def feed(self, lineno: int, record: dict[str, Any]) -> None:
        if self.failure is not None:
            return
        self.count += 1
        seq = record.get("seq")
        if record.get("prev_hash") != self.prev:
            self._fail(f"line {lineno}: prev_hash mismatch", seq)
        elif type(seq) is not int or seq != self.count:
            self._fail(f"line {lineno}: sequence mismatch", seq)
        else:
            try:
                expected = hash_record(self.prev, record)
            except (ValueError, RecursionError):  # pragma: no cover - defensive
                self._fail(f"line {lineno}: record cannot be hashed", seq)
                return
            if record.get("hash") != expected:
                self._fail(f"line {lineno}: hash mismatch (record was altered)", seq)
            else:
                self.prev = expected

    def result(self) -> dict[str, Any]:
        if self.failure is not None:
            return self.failure
        return {"ok": True, "records": self.count, "tip_hash": self.prev, "error": None}


def _missing(p: Path) -> dict[str, Any]:
    return {"ok": False, "records": 0, "error": f"audit log not found: {p}"}


def verify_chain(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Verify every link and hash in an audit log, streaming line by line."""
    p = Path(path)
    if not p.exists():
        return _missing(p)
    chain = _Chain()
    with _snapshot(p) as lines:
        for lineno, raw in lines:
            try:
                record = _parse_line(raw, lineno)
            except AuditLogError as exc:
                chain._fail(str(exc), with_seq=False)
                break
            chain.feed(lineno, record)
            if chain.failure is not None:
                break
    return chain.result()


def _cost(value: Any) -> float:
    try:
        cost = float(value or 0.0)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return cost if math.isfinite(cost) else 0.0


_TOOL_FIELDS = {
    "executed": "executed",
    "shadow_intercepted": "intercepted",
    "policy_blocked": "blocked",
    "kill_blocked": "blocked",
    "error": "errors",
}


def burn_in_report(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Summarize an audit log and decide whether shadow burn-in passed.

    The log is streamed once; memory use grows only with the number of runs and tools.
    """
    p = Path(path)
    chain = _Chain()
    records = 0
    reads = 0
    intercepted = 0
    policy_blocks = 0
    kill_blocks = 0
    live_writes = 0
    errors = 0
    sampling_observed = 0
    estimated_cost = 0.0
    executed_cost = 0.0
    shadow_seen = False
    shadow_live_writes = False
    runs: set[str] = set()
    modes: set[str] = set()
    tools: dict[str, dict[str, Any]] = {}

    exists = p.exists()
    if exists:
        with _snapshot(p) as lines:
            for lineno, raw in lines:
                try:
                    row = _parse_line(raw, lineno)
                except AuditLogError as exc:
                    if chain.failure is None:
                        chain._fail(str(exc), with_seq=False)
                    continue
                chain.feed(lineno, row)
                records += 1
                if row.get("run_id"):
                    runs.add(str(row["run_id"]))
                mode = row.get("harness_mode")
                if mode:
                    modes.add(str(mode))
                outcome = row.get("outcome")
                tool_mode = row.get("tool_mode")
                cost = _cost(row.get("cost_usd"))
                if mode == "shadow":
                    shadow_seen = True
                    if tool_mode == "write" and outcome in ("executed", "error"):
                        shadow_live_writes = True
                if outcome == "executed" and tool_mode == "read":
                    reads += 1
                    executed_cost += cost
                elif outcome == "shadow_intercepted":
                    intercepted += 1
                    estimated_cost += cost
                elif outcome == "policy_blocked":
                    policy_blocks += 1
                elif outcome == "kill_blocked":
                    kill_blocks += 1
                elif outcome == "executed" and tool_mode == "write":
                    live_writes += 1
                    executed_cost += cost
                elif outcome == "error":
                    errors += 1
                    executed_cost += cost
                elif outcome == "sampling_observed":
                    sampling_observed += 1
                tool = row.get("tool")
                bucket = _TOOL_FIELDS.get(outcome) if isinstance(outcome, str) else None
                if tool and bucket:
                    stats = tools.setdefault(
                        str(tool),
                        {
                            "mode": str(tool_mode or "unknown"),
                            "calls": 0,
                            "executed": 0,
                            "intercepted": 0,
                            "blocked": 0,
                            "errors": 0,
                            "cost_usd": 0.0,
                        },
                    )
                    stats["calls"] += 1
                    stats[bucket] += 1
                    if bucket != "blocked":
                        stats["cost_usd"] += cost

    integrity = chain.result() if exists else _missing(p)
    for stats in tools.values():
        stats["cost_usd"] = round(stats["cost_usd"], 6)

    reasons: list[str] = []
    if not integrity.get("ok"):
        reasons.append(f"hash chain invalid: {integrity.get('error')}")
    if policy_blocks:
        reasons.append(f"{policy_blocks} policy block(s) during the recorded runs")
    if kill_blocks:
        reasons.append(f"{kill_blocks} kill-switch block(s)")
    if errors:
        reasons.append(f"{errors} tool error(s) during the recorded runs")
    if not shadow_seen:
        reasons.append("no shadow-mode events recorded")
    if shadow_live_writes:
        reasons.append("writes executed while the harness was in shadow mode")

    return {
        "integrity": integrity,
        "records": records,
        "runs": sorted(runs),
        "modes": sorted(modes),
        "reads_executed": reads,
        "writes_intercepted": intercepted,
        "writes_executed_live": live_writes,
        "policy_blocks": policy_blocks,
        "kill_blocks": kill_blocks,
        "errors": errors,
        "sampling_observed": sampling_observed,
        "estimated_shadow_cost_usd": round(estimated_cost, 6),
        "executed_cost_usd": round(executed_cost, 6),
        "tools": dict(sorted(tools.items())),
        "burn_in_passed": not reasons,
        "burn_in_reasons": reasons,
    }


def _chain_label(report: dict[str, Any]) -> str:
    integrity = report["integrity"]
    return "VALID" if integrity.get("ok") else "INVALID (" + str(integrity.get("error")) + ")"


def format_report(report: dict[str, Any]) -> str:
    """Render a burn-in report as plain text."""
    verdict = "PASSED" if report["burn_in_passed"] else "NOT PASSED"
    lines = [
        "Shadowbrake burn-in report",
        "==========================",
        f"Hash chain:            {_chain_label(report)}",
        f"Records:               {report['records']}",
        f"Runs:                  {', '.join(report['runs']) or '-'}",
        f"Harness modes:         {', '.join(report['modes']) or '-'}",
        f"Reads executed:        {report['reads_executed']}",
        f"Writes intercepted:    {report['writes_intercepted']}",
        f"Writes executed live:  {report['writes_executed_live']}",
        f"Policy blocks:         {report['policy_blocks']}",
        f"Kill-switch blocks:    {report['kill_blocks']}",
        f"Tool errors:           {report.get('errors', 0)}",
    ]
    if report.get("sampling_observed"):
        lines.append(f"Sampling observed:     {report['sampling_observed']}")
    lines.extend(
        [
            "Estimated shadow cost: $" + format(report["estimated_shadow_cost_usd"], ".4f"),
            "Executed cost:         $" + format(report["executed_cost_usd"], ".4f"),
            f"Shadow burn-in:        {verdict}",
        ]
    )
    lines.extend(f"  - {reason}" for reason in report["burn_in_reasons"])
    return "\n".join(lines)


def _md(value: Any) -> str:
    text = str(value).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'")
    return " ".join(text.splitlines())


def format_report_markdown(report: dict[str, Any]) -> str:
    """Render a burn-in report as GitHub-flavoured Markdown."""
    verdict = "PASSED" if report["burn_in_passed"] else "NOT PASSED"
    rows: list[tuple[str, Any]] = [
        ("Hash chain", _chain_label(report)),
        ("Records", report["records"]),
        ("Runs", ", ".join(report["runs"]) or "-"),
        ("Harness modes", ", ".join(report["modes"]) or "-"),
        ("Reads executed", report["reads_executed"]),
        ("Writes intercepted", report["writes_intercepted"]),
        ("Writes executed live", report["writes_executed_live"]),
        ("Policy blocks", report["policy_blocks"]),
        ("Kill-switch blocks", report["kill_blocks"]),
        ("Tool errors", report.get("errors", 0)),
    ]
    if report.get("sampling_observed"):
        rows.append(("Sampling observed", report["sampling_observed"]))
    rows.extend(
        [
            ("Estimated shadow cost", "$" + format(report["estimated_shadow_cost_usd"], ".4f")),
            ("Executed cost", "$" + format(report["executed_cost_usd"], ".4f")),
        ]
    )
    lines = [
        f"## Shadowbrake burn-in report: {verdict}",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        *(f"| {label} | {_md(value)} |" for label, value in rows),
    ]
    tools: dict[str, dict[str, Any]] = report.get("tools") or {}
    if tools:
        lines += [
            "",
            "### Tools",
            "",
            "| Tool | Mode | Calls | Executed | Intercepted | Blocked | Errors | Cost (USD) |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for name, s in tools.items():
            lines.append(
                f"| `{_md(name)}` | {_md(s['mode'])} | {s['calls']} | {s['executed']} | "
                f"{s['intercepted']} | {s['blocked']} | {s['errors']} | {s['cost_usd']:.4f} |"
            )
    if report["burn_in_reasons"]:
        lines += ["", "### Blockers", ""]
        lines.extend(f"- {_md(reason)}" for reason in report["burn_in_reasons"])
    else:
        lines += ["", "Ready to promote from `shadow` to `live`."]
    return "\n".join(lines)
