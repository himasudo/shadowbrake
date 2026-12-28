"""Global kill switch backed by a storage backend, an environment variable, and process memory."""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

from .backends import FileKillSwitchBackend, KillSwitchBackend
from .errors import ConfigurationError, KillSwitchActiveError

__all__ = ["DEFAULT_KILL_PATH", "ENV_VAR", "KillSwitch"]

DEFAULT_KILL_PATH = ".shadowbrake/killswitch"
ENV_VAR = "SHADOWBRAKE_KILL"
_FALSY = frozenset({"", "0", "false", "no", "off", "n", "f"})


def _truthy(value: str | None) -> bool:
    """Only recognised "off" values disable the switch; anything else fails closed."""
    if value is None:
        return False
    return value.strip().lower() not in _FALSY


class KillSwitch:
    """Trip and inspect the kill switch.

    Active when any of these is true:

    - the storage backend is active (by default, the state file exists)
    - SHADOWBRAKE_KILL is set to anything other than an "off" value
      (empty, 0, false, no, off)
    - trip(persist=False) was called on this instance

    Pass backend= to store the switch in a shared store such as Redis or
    Postgres instead of a local file.
    """

    def __init__(
        self,
        path: str | os.PathLike[str] | None = None,
        env_var: str = ENV_VAR,
        *,
        backend: KillSwitchBackend | None = None,
    ) -> None:
        if backend is not None and path is not None:
            raise ConfigurationError("pass only one of path and backend to KillSwitch")
        if backend is not None and not isinstance(backend, KillSwitchBackend):
            raise ConfigurationError("backend must implement KillSwitchBackend")
        self.backend: KillSwitchBackend = (
            backend
            if backend is not None
            else FileKillSwitchBackend(path if path is not None else DEFAULT_KILL_PATH)
        )
        self._file = self.backend if isinstance(self.backend, FileKillSwitchBackend) else None
        self.path: Path | None = self._file.path if self._file is not None else None
        self.env_var = env_var
        self._lock = threading.RLock()
        self._programmatic = False
        self._programmatic_reason: str | None = None
        self._backend_reason: str | None = None

    def trip(self, reason: str = "manual", *, persist: bool = True) -> None:
        """Activate the kill switch.

        A persisted trip lives in the backend, so another process sharing that
        backend can clear it. persist=False trips only this instance.
        If persisting fails, this instance is tripped anyway before the error propagates.
        """
        reason = str(reason)
        with self._lock:
            if persist:
                try:
                    self.backend.trip(reason)
                except BaseException:
                    self._programmatic = True
                    self._programmatic_reason = reason
                    raise
                self._backend_reason = reason
            else:
                self._programmatic = True
                self._programmatic_reason = reason

    def resume(self) -> None:
        """Clear the in-process trip and the backend state."""
        with self._lock:
            self._programmatic = False
            self._programmatic_reason = None
            self._backend_reason = None
            self.backend.resume()

    def status(self) -> dict[str, Any]:
        """Return a snapshot of every kill-switch source."""
        with self._lock:
            programmatic = self._programmatic
            programmatic_reason = self._programmatic_reason
            backend_reason = self._backend_reason
        failure: str | None = None
        try:
            backend_active = bool(self.backend.is_active())
        except Exception as exc:
            # Fail closed when the backend cannot be inspected.
            backend_active = True
            failure = f"kill switch backend unavailable: {type(exc).__name__}"
        if not backend_active:
            with self._lock:
                self._backend_reason = None
        env_active = _truthy(os.environ.get(self.env_var))
        reason: str | None = None
        tripped_at: str | None = None
        sources: list[str] = []
        if backend_active:
            sources.append("file" if self._file is not None and failure is None else "backend")
            if failure is not None:
                reason = failure
            else:
                reader = getattr(self.backend, "read_state", None)
                state_reason: Any = None
                state_at: Any = None
                if callable(reader):
                    try:
                        state_reason, state_at = reader()
                    except Exception:
                        state_reason, state_at = None, None
                reason = (
                    state_reason
                    if isinstance(state_reason, str) and state_reason
                    else (backend_reason or "kill switch backend active")
                )
                tripped_at = state_at if isinstance(state_at, str) else None
        if env_active:
            sources.append("env")
            reason = reason or f"{self.env_var} is set"
        if programmatic:
            sources.append("programmatic")
            reason = reason or programmatic_reason
        return {
            "active": bool(sources),
            "source": "+".join(sources) or None,
            "reason": reason,
            "tripped_at": tripped_at,
            "path": str(self.path) if self.path is not None else None,
            "env_var": self.env_var,
            "file_active": backend_active and self._file is not None,
            "backend_active": backend_active,
            "env_active": env_active,
            "programmatic": programmatic,
        }

    def is_active(self) -> bool:
        return bool(self.status()["active"])

    def check(self) -> None:
        """Raise KillSwitchActiveError if the switch is active."""
        info = self.status()
        if info["active"]:
            reason = info.get("reason") or "kill switch active"
            raise KillSwitchActiveError(
                f"Kill switch is active ({info.get('source')}): {reason}",
                reason=reason,
                source=info.get("source"),
            )
