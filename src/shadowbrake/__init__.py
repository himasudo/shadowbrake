"""Shadowbrake: shadow-mode and kill-switch harness for production AI agents."""

from __future__ import annotations

from .audit import AuditLog, burn_in_report, verify_chain
from .backends import (
    AuditSink,
    FileAuditSink,
    FileKillSwitchBackend,
    FileSpendLedgerBackend,
    KillSwitchBackend,
    SpendLedgerBackend,
)
from .errors import (
    AuditLogError,
    ConfigurationError,
    KillSwitchActiveError,
    PolicyViolationError,
    ShadowbrakeError,
)
from .harness import Harness, HarnessMode, ShadowResult, ToolKind
from .killswitch import KillSwitch
from .policy import Policy, PolicyDecision, PolicyEngine, ToolPolicy
from .redaction import redact

__version__ = "0.3.1"

__all__ = [
    "AuditLog",
    "AuditLogError",
    "AuditSink",
    "ConfigurationError",
    "FileAuditSink",
    "FileKillSwitchBackend",
    "FileSpendLedgerBackend",
    "Harness",
    "HarnessMode",
    "KillSwitch",
    "KillSwitchActiveError",
    "KillSwitchBackend",
    "Policy",
    "PolicyDecision",
    "PolicyEngine",
    "PolicyViolationError",
    "ShadowResult",
    "ShadowbrakeError",
    "SpendLedgerBackend",
    "ToolKind",
    "ToolPolicy",
    "__version__",
    "burn_in_report",
    "redact",
    "verify_chain",
]
