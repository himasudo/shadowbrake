"""Pluggable storage backends for the kill switch, spend ledger, and audit log.

The default implementations keep state in local files and are meant for a
single host. Multi-replica deployments can supply any object that satisfies
these protocols, for example one backed by Redis, Postgres, or OpenTelemetry.
"""

from __future__ import annotations

import json
import math
import os
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from ._io import atomic_write_text, sidecar_lock
from .errors import ShadowbrakeError

__all__ = [
    "AuditSink",
    "FileAuditSink",
    "FileKillSwitchBackend",
    "FileSpendLedgerBackend",
    "KillSwitchBackend",
    "SpendLedgerBackend",
]

_EPSILON = 1e-12
_MAX_STATE_BYTES = 64 * 1024
_PRESENT = "kill switch file present"


class _LedgerError(ShadowbrakeError):
    pass


@runtime_checkable
class KillSwitchBackend(Protocol):
    """Shared kill-switch state.

    Implementations should make trip() durable and visible to every replica.
    An exception raised by is_active() is treated as an active kill switch.

    Backends may optionally implement ``read_state() -> tuple[str | None, str | None]``
    returning ``(reason, tripped_at)`` so every replica reports the current
    reason and timestamp rather than only the replica that called ``trip()``.
    """

    def is_active(self) -> bool: ...

    def trip(self, reason: str) -> None: ...

    def resume(self) -> None: ...


@runtime_checkable
class SpendLedgerBackend(Protocol):
    """Daily spend ledger shared by every process that uses it."""

    def reserve(self, day_key: str, amount_usd: float, ceiling_usd: float | None) -> bool:
        """Atomically add amount_usd to day_key unless that exceeds ceiling_usd.

        Return True when the amount was recorded and False when the ceiling
        would be exceeded. A ceiling of None means no limit.
        """
        ...

    def current_spend(self, day_key: str) -> float:
        """Return the amount recorded for day_key."""
        ...


@runtime_checkable
class AuditSink(Protocol):
    """Destination for audit records."""

    def append(self, entry: dict[str, Any]) -> Any:
        """Persist one audit record. Raise on failure."""
        ...

    def check_writable(self) -> None:
        """Raise if the sink cannot currently accept records."""
        ...


class FileKillSwitchBackend:
    """Kill-switch state stored as a local file. The file's presence means active."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)

    def is_active(self) -> bool:
        try:
            os.lstat(self.path)
        except FileNotFoundError:
            return False
        except OSError:
            # Fail closed when the state file cannot be inspected.
            return True
        return True

    def trip(self, reason: str) -> None:
        payload = {
            "active": True,
            "reason": str(reason),
            "tripped_at": datetime.now(timezone.utc).isoformat(),
        }
        atomic_write_text(self.path, json.dumps(payload, indent=2, sort_keys=True) + "\n")

    def resume(self) -> None:
        self.path.unlink(missing_ok=True)

    def read_state(self) -> tuple[str, str | None]:
        """Return (reason, tripped_at) from the state file."""
        try:
            info = os.stat(self.path)
            if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_STATE_BYTES:
                return _PRESENT, None
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            return _PRESENT, None
        if not isinstance(data, dict):
            return _PRESENT, None
        reason = data.get("reason")
        tripped_at = data.get("tripped_at")
        return (
            reason if isinstance(reason, str) and reason else _PRESENT,
            tripped_at if isinstance(tripped_at, str) else None,
        )


def _within(total: float, ceiling: float | None) -> bool:
    return ceiling is None or total <= ceiling + _EPSILON


class FileSpendLedgerBackend:
    """Daily spend stored in a local JSON file, serialized across processes."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)

    def _load(self) -> dict[str, float]:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise _LedgerError(f"daily ledger unreadable: {exc}") from exc
        try:
            loaded = json.loads(raw)
            if not isinstance(loaded, dict):
                raise ValueError("ledger is not a JSON object")
            data: dict[str, float] = {}
            for k, v in loaded.items():
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    raise ValueError(f"ledger value for {k!r} is not a number")
                amount = float(v)
                if not math.isfinite(amount) or amount < 0:
                    raise ValueError(f"ledger value for {k!r} is invalid")
                data[str(k)] = amount
        except (ValueError, OverflowError, RecursionError) as exc:
            raise _LedgerError(f"daily ledger corrupt: {exc}") from exc
        return data

    def current_spend(self, day_key: str) -> float:
        return self._load().get(day_key, 0.0)

    def reserve(self, day_key: str, amount_usd: float, ceiling_usd: float | None) -> bool:
        with sidecar_lock(self.path):
            data = self._load()
            total = data.get(day_key, 0.0) + amount_usd
            if not _within(total, ceiling_usd):
                return False
            data[day_key] = total
            atomic_write_text(self.path, json.dumps(data, indent=2, sort_keys=True) + "\n")
        return True


class _MemorySpendLedger:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[str, float] = {}

    def current_spend(self, day_key: str) -> float:
        with self._lock:
            return self._data.get(day_key, 0.0)

    def reserve(self, day_key: str, amount_usd: float, ceiling_usd: float | None) -> bool:
        with self._lock:
            total = self._data.get(day_key, 0.0) + amount_usd
            if not _within(total, ceiling_usd):
                return False
            self._data = {day_key: total}
        return True


class FileAuditSink:
    """Hash-chained JSONL audit sink backed by a local file."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        from .audit import AuditLog

        self.path = Path(path)
        self._log = AuditLog(self.path)

    def append(self, entry: dict[str, Any]) -> dict[str, Any]:
        return self._log.append(entry)

    def check_writable(self) -> None:
        self._log.check_writable()
