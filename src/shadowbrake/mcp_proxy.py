"""Zero-dependency stdio MCP proxy that shadows write tools."""

from __future__ import annotations

import contextlib
import json
import os
import queue
import signal
import subprocess
import sys
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any, Literal

from .audit import AuditLog, json_safe
from .backends import AuditSink
from .errors import AuditLogError, ConfigurationError, ShadowbrakeError
from .killswitch import KillSwitch
from .policy import PolicyDecision, PolicyEngine
from .redaction import redact

__all__ = ["MCPShadowProxy", "classify_tool", "run_mcp_proxy"]

WRITE_PREFIXES = (
    "create_",
    "delete_",
    "update_",
    "send_",
    "refund_",
    "drop_",
    "write_",
    "insert_",
    "remove_",
    "put_",
    "patch_",
    "cancel_",
    "pay_",
    "charge_",
    "publish_",
    "set_",
)

READ_PREFIXES = (
    "get_",
    "list_",
    "read_",
    "search_",
    "find_",
    "describe_",
    "lookup_",
)

_WRITE_TOKENS = ("create_", "delete_", "update_", "send_", "refund_", "drop_")
_HEADER_PREFIXES = (b"content-length:", b"content-type:")
MAX_MESSAGE_BYTES = 16 * 1024 * 1024

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
BLOCKED_ERROR = -32001


def classify_tool(
    name: str,
    *,
    write_tools: Iterable[str] | None = None,
    read_tools: Iterable[str] | None = None,
) -> Literal["read", "write"]:
    """Return 'write' or 'read'. Explicit lists win. Unknown tools are treated as writes.

    Ambiguous prefixes such as query_ and fetch_ are not treated as reads; list
    those tools in read_tools if they are known to be side-effect free.
    """
    writes = {t.strip() for t in (write_tools or []) if t and t.strip()}
    reads = {t.strip() for t in (read_tools or []) if t and t.strip()}
    if name in writes:
        return "write"
    if name in reads:
        return "read"
    lowered = name.lower()
    if lowered.startswith(WRITE_PREFIXES) or any(token in lowered for token in _WRITE_TOKENS):
        return "write"
    if lowered.startswith(READ_PREFIXES):
        return "read"
    # Fail closed: an unclassified tool is treated as a write.
    return "write"


class FramingError(ValueError):
    """A message could not be decoded."""

    def __init__(self, message: str, framing: str, *, fatal: bool = False) -> None:
        super().__init__(message)
        self.framing = framing
        self.fatal = fatal


def _decode(raw: bytes, framing: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise FramingError(f"invalid JSON: {exc}", framing) from exc


def _read_message(stream: IO[bytes]) -> tuple[Any, str]:
    """Read one JSON-RPC message. Supports newline-delimited JSON and Content-Length framing.

    Returns (message, framing) where framing is 'ndjson' or 'headers'.
    EOF returns (None, '').
    """
    while True:
        line = stream.readline(MAX_MESSAGE_BYTES + 1)
        if not line:
            return None, ""
        if len(line) > MAX_MESSAGE_BYTES:
            raise FramingError("message exceeds size limit", "ndjson", fatal=True)
        stripped = line.strip()
        if not stripped:
            continue
        if not stripped.lower().startswith(_HEADER_PREFIXES):
            return _decode(stripped, "ndjson"), "ndjson"

        headers: dict[str, str] = {}
        current = stripped
        while current:
            key, sep, value = current.decode("ascii", errors="replace").partition(":")
            if not sep:
                raise FramingError("malformed header", "headers", fatal=True)
            headers[key.strip().lower()] = value.strip()
            nxt = stream.readline(MAX_MESSAGE_BYTES + 1)
            if not nxt:
                raise FramingError("unexpected EOF in headers", "headers", fatal=True)
            current = nxt.strip()
        try:
            length = int(headers.get("content-length", ""))
        except ValueError as exc:
            raise FramingError("invalid Content-Length", "headers", fatal=True) from exc
        if length <= 0 or length > MAX_MESSAGE_BYTES:
            raise FramingError("Content-Length out of range", "headers", fatal=True)
        body = stream.read(length)
        if len(body) < length:
            raise FramingError("unexpected EOF in body", "headers", fatal=True)
        return _decode(body, "headers"), "headers"


def _write_message(stream: IO[bytes], message: Any, framing: str, lock: threading.Lock) -> None:
    raw = json.dumps(message, separators=(",", ":")).encode("utf-8")
    with lock:
        if framing == "headers":
            stream.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
        else:
            stream.write(raw + b"\n")
        stream.flush()


def _shadow_response(
    req_id: Any, tool: str, arguments: Any, reason: str, stub: Any = None
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "shadowbrake": "intercepted",
        "tool": tool,
        "arguments": arguments,
        "executed": False,
        "reason": reason,
    }
    if stub is not None:
        payload["shadow_result"] = json_safe(stub)
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{"type": "text", "text": json.dumps(payload)}],
            "isError": False,
            "structuredContent": payload,
        },
    }


def _error_response(req_id: Any, message: str, code: int = BLOCKED_ERROR) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _valid_id(req_id: Any) -> bool:
    return req_id is None or (isinstance(req_id, (str, int)) and not isinstance(req_id, bool))


@dataclass
class _Batch:
    client_out: IO[bytes]
    framing: str
    replies: dict[int, dict[str, Any]] = field(default_factory=dict)
    waiting: int = 0
    sealed: bool = False


class MCPShadowProxy:
    """Interpose Shadowbrake controls between an MCP client and a stdio MCP server."""

    def __init__(
        self,
        command: list[str],
        *,
        mode: str | None = None,
        write_tools: Iterable[str] | None = None,
        read_tools: Iterable[str] | None = None,
        audit_path: str | os.PathLike[str] = ".shadowbrake/audit.jsonl",
        kill_switch: KillSwitch | None = None,
        policy: PolicyEngine | None = None,
        block_reads_on_kill: bool = False,
        run_id: str = "mcp",
        redact_audit: bool | None = None,
        audit_sink: AuditSink | None = None,
    ) -> None:
        if not command:
            raise ConfigurationError("MCP server command is required")
        self.policy = policy if policy is not None else PolicyEngine()
        resolved = mode if mode is not None else (self.policy.mode or "shadow")
        if resolved not in {"shadow", "enforce", "live"}:
            raise ConfigurationError("mode must be shadow, enforce, or live")
        self.command = list(command)
        self.mode = resolved
        self.write_tools = [*self.policy.write_tools, *(write_tools or [])]
        self.read_tools = [*self.policy.read_tools, *(read_tools or [])]
        self.audit = AuditLog(sink=audit_sink) if audit_sink is not None else AuditLog(audit_path)
        self.kill_switch = kill_switch or KillSwitch(Path(audit_path).parent / "killswitch")
        self.block_reads_on_kill = block_reads_on_kill or self.policy.block_reads_on_kill
        self.redact_audit = self.policy.redact_audit if redact_audit is None else redact_audit
        self.run_id = run_id
        self._client_framing = "ndjson"
        self._server_framing = "ndjson"
        self._server_framing_seen = False
        self._out_lock = threading.Lock()
        self._child_lock = threading.Lock()
        self._pending: dict[Any, dict[str, Any]] = {}
        self._pending_lock = threading.RLock()
        self._server_failed = False
        self._child_stdin: IO[bytes] | None = None
        self._batched: dict[Any, tuple[_Batch, int]] = {}

    def _log(self, **event: Any) -> None:
        policy = event.get("policy")
        rules = policy.get("rules", []) if isinstance(policy, dict) else []
        if self.redact_audit or "pii" in rules:
            if "arguments" in event:
                event["arguments"] = redact(event["arguments"])
            preview = event.get("diff_preview")
            if isinstance(preview, dict) and "arguments" in preview:
                event["diff_preview"] = {**preview, "arguments": redact(preview["arguments"])}
            if isinstance(policy, dict):
                event["policy"] = {**policy, "reasons": redact(policy.get("reasons", []))}
        event.setdefault("run_id", self.run_id)
        event.setdefault("event", "mcp_tool_call")
        event.setdefault("harness_mode", self.mode)
        event.setdefault("cost_usd", 0.0)
        self.audit.append(event)

    def _reply(self, client_out: IO[bytes], message: dict[str, Any]) -> None:
        _write_message(client_out, message, self._client_framing, self._out_lock)

    def _forward(self, child_stdin: IO[bytes], msg: dict[str, Any]) -> None:
        _write_message(child_stdin, msg, self._server_framing, self._child_lock)

    def _handle_client_message(
        self, msg: Any, child_stdin: IO[bytes], client_out: IO[bytes]
    ) -> None:
        self._child_stdin = child_stdin
        if isinstance(msg, list):
            self._handle_batch(msg, child_stdin, client_out)
            return
        self._handle_one(
            msg,
            lambda m: self._forward(child_stdin, m),
            lambda r: self._reply(client_out, r),
        )

    def _handle_batch(
        self, items: list[Any], child_stdin: IO[bytes], client_out: IO[bytes]
    ) -> None:
        if not items:
            self._reply(client_out, _error_response(None, "Invalid Request", INVALID_REQUEST))
            return
        batch = _Batch(client_out, self._client_framing)
        seen: set[Any] = set()
        for index, item in enumerate(items):

            def reply(response: dict[str, Any], index: int = index) -> None:
                with self._pending_lock:
                    batch.replies[index] = response

            def forward(m: dict[str, Any], index: int = index) -> None:
                if "method" in m and "id" in m and _valid_id(m["id"]):
                    with self._pending_lock:
                        self._batched[m["id"]] = (batch, index)
                        batch.waiting += 1
                self._forward(child_stdin, m)

            if isinstance(item, dict) and "method" in item and "id" in item:
                req_id = item["id"]
                if not _valid_id(req_id):
                    reply(_error_response(None, "Invalid Request id", INVALID_REQUEST))
                    continue
                with self._pending_lock:
                    in_flight = req_id in self._batched or req_id in self._pending
                if req_id in seen or in_flight:
                    reply(_error_response(req_id, "Duplicate request id", INVALID_REQUEST))
                    continue
                seen.add(req_id)
            self._handle_one(item, forward, reply)
        with self._pending_lock:
            batch.sealed = True
            self._flush_batch(batch)

    def _flush_batch(self, batch: _Batch) -> None:
        if batch.sealed and batch.waiting == 0 and batch.replies:
            payload = [batch.replies[i] for i in sorted(batch.replies)]
            batch.replies = {}
            _write_message(batch.client_out, payload, batch.framing, self._out_lock)

    def _handle_one(
        self,
        msg: Any,
        forward: Callable[[dict[str, Any]], None],
        reply: Callable[[dict[str, Any]], None],
    ) -> None:
        if not isinstance(msg, dict):
            reply(_error_response(None, "Invalid Request", INVALID_REQUEST))
            return
        if msg.get("method") != "tools/call":
            forward(msg)
            return

        is_notification = "id" not in msg
        req_id = msg.get("id")
        if not _valid_id(req_id):
            reply(_error_response(None, "Invalid Request id", INVALID_REQUEST))
            return

        def respond(response: dict[str, Any]) -> None:
            if not is_notification:
                reply(response)

        params = msg.get("params")
        tool = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if arguments is None:
            arguments = {}
        if not isinstance(tool, str) or not tool or not isinstance(arguments, dict):
            respond(_error_response(req_id, "Invalid tools/call params", INVALID_PARAMS))
            return

        kind = classify_tool(tool, write_tools=self.write_tools, read_tools=self.read_tools)
        cost_error: PolicyDecision | None = None
        try:
            cost = self.policy.cost_for(tool, arguments)
        except Exception as exc:
            cost = 0.0
            cost_error = PolicyDecision(
                allowed=False,
                reasons=[f"cost_usd callable failed: {type(exc).__name__}"],
                rules=["cost"],
            )
        base: dict[str, Any] = {
            "tool": tool,
            "tool_mode": kind,
            "arguments": arguments,
            "cost_usd": cost,
        }

        if self._kill_blocked(kind, base, req_id, respond):
            return

        decision = cost_error or self.policy.evaluate(
            tool=tool,
            tool_mode=kind,
            args=(),
            kwargs=arguments,
            cost_usd=cost,
            harness_mode=self.mode,
            run_id=self.run_id,
        )
        base["policy"] = decision.to_dict()
        shadowed = kind == "write" and self.mode == "shadow"
        if decision.allowed:
            if self._kill_blocked(kind, base, req_id, respond):
                return
            if not shadowed:
                if is_notification:
                    # tools/call is a request; a notification cannot be audited on completion.
                    self._log(
                        **base, outcome="policy_blocked", error="tools/call notification rejected"
                    )
                    return
                with self._pending_lock:
                    duplicate = req_id in self._pending
                if duplicate:
                    respond(_error_response(req_id, "Duplicate request id", INVALID_REQUEST))
                    return
            # Confirm the call can be audited before charging any budget.
            self.audit.check_writable()
            decision = self.policy._reserve(decision, cost, counts_toward_daily=not shadowed)
            base["policy"] = decision.to_dict()
        if not decision.allowed:
            self._log(**base, outcome="policy_blocked")
            shown = decision.reasons
            if self.redact_audit or "pii" in decision.rules:
                shown = redact(shown)
            reasons = "; ".join(shown)
            respond(_error_response(req_id, f"Policy blocked {tool}: {reasons}"))
            return

        if shadowed:
            self._log(
                **base,
                outcome="shadow_intercepted",
                diff_preview={"action": tool, "arguments": arguments, "applied": False},
            )
            stub = self.policy._tool_policy(tool).shadow_result
            respond(
                _shadow_response(req_id, tool, arguments, "write intercepted in shadow mode", stub)
            )
            return

        with self._pending_lock:
            self._pending[req_id] = base
        forward(msg)

    def _kill_blocked(self, kind: str, base: dict[str, Any], req_id: Any, respond: Any) -> bool:
        if kind != "write" and not self.block_reads_on_kill:
            return False
        info = self.kill_switch.status()
        if not info["active"]:
            return False
        self._log(**base, outcome="kill_blocked", error=info.get("reason"))
        reason = info.get("reason") or "kill switch active"
        respond(_error_response(req_id, f"Kill switch is active: {reason}"))
        return True

    def _sampling_allowed(self, msg: dict[str, Any]) -> bool:
        base: dict[str, Any] = {
            "event": "mcp_sampling",
            "tool": "sampling/createMessage",
            "arguments": msg.get("params") or {},
        }
        info = self.kill_switch.status()
        if info["active"]:
            self._log(**base, outcome="kill_blocked", error=info.get("reason"))
            reason = info.get("reason") or "kill switch active"
            if "id" in msg and self._child_stdin is not None:
                self._forward(
                    self._child_stdin,
                    _error_response(msg["id"], f"Kill switch is active: {reason}"),
                )
            return False
        self._log(**base, outcome="sampling_observed")
        return True

    def _process_server_item(self, msg: Any) -> bool:
        if (
            isinstance(msg, dict)
            and msg.get("method") == "sampling/createMessage"
            and not self._sampling_allowed(msg)
        ):
            return False
        if isinstance(msg, dict) and "method" not in msg and "id" in msg:
            req_id = msg["id"]
            meta = None
            if _valid_id(req_id):
                with self._pending_lock:
                    meta = self._pending.pop(req_id, None)
            if meta is not None:
                result = msg.get("result")
                failed = "error" in msg or (
                    isinstance(result, dict) and result.get("isError") is True
                )
                self._log(**meta, outcome="error" if failed else "executed")
            if _valid_id(req_id):
                with self._pending_lock:
                    slot = self._batched.pop(req_id, None)
                    if slot is not None:
                        batch, index = slot
                        batch.replies[index] = msg
                        batch.waiting -= 1
                        self._flush_batch(batch)
                        return False
        return True

    def _handle_server_message(self, msg: Any, client_out: IO[bytes]) -> None:
        if isinstance(msg, list):
            kept = [item for item in msg if self._process_server_item(item)]
            if kept:
                _write_message(client_out, kept, self._client_framing, self._out_lock)
            return
        if self._process_server_item(msg):
            _write_message(client_out, msg, self._client_framing, self._out_lock)

    def _pump_server(self, child_stdout: IO[bytes], client_out: IO[bytes]) -> None:
        try:
            while True:
                try:
                    msg, framing = _read_message(child_stdout)
                except FramingError as exc:
                    print(f"shadowbrake: dropping server output: {exc}", file=sys.stderr)
                    if exc.fatal:
                        self._server_failed = True
                        return
                    continue
                if not framing:
                    return
                self._server_framing = framing
                self._server_framing_seen = True
                self._handle_server_message(msg, client_out)
        except (OSError, ValueError):
            self._server_failed = True
            return
        except AuditLogError as exc:
            self._server_failed = True
            print(f"shadowbrake: audit log failure: {exc}", file=sys.stderr)

    def _read_client(self, client_in: IO[bytes], inbox: queue.Queue[Any]) -> None:
        try:
            while True:
                try:
                    item: Any = _read_message(client_in)
                except FramingError as exc:
                    inbox.put(exc)
                    if exc.fatal:
                        return
                    continue
                inbox.put(item)
                if not item[1]:
                    return
        except (OSError, ValueError) as exc:
            inbox.put(exc)

    def run(self, stdin: IO[bytes] | None = None, stdout: IO[bytes] | None = None) -> int:
        """Run the proxy until the client closes its input or the server exits."""
        # Read through a private handle so the reader thread never holds sys.stdin's lock.
        client_in: IO[bytes] = (
            stdin if stdin is not None else os.fdopen(os.dup(sys.stdin.fileno()), "rb")
        )
        client_out = stdout if stdout is not None else sys.stdout.buffer
        child = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            start_new_session=os.name == "posix",
        )
        child_stdin = child.stdin
        child_stdout = child.stdout
        if child_stdin is None or child_stdout is None:  # pragma: no cover
            child.kill()
            raise RuntimeError("failed to open MCP server pipes")

        self._child_stdin = child_stdin
        restore = _install_signal_handlers()
        thread = threading.Thread(
            target=self._pump_server, args=(child_stdout, client_out), daemon=True
        )
        inbox: queue.Queue[Any] = queue.Queue(maxsize=64)
        reader = threading.Thread(target=self._read_client, args=(client_in, inbox), daemon=True)
        terminated: int | None = None
        failed = False
        try:
            thread.start()
            reader.start()
            while True:
                try:
                    item = inbox.get(timeout=0.05)
                except queue.Empty:
                    if not thread.is_alive():
                        break
                    continue
                if isinstance(item, FramingError):
                    self._client_framing = item.framing
                    self._reply(
                        client_out, _error_response(None, f"Parse error: {item}", PARSE_ERROR)
                    )
                    if item.fatal:
                        break
                    continue
                if isinstance(item, Exception):
                    break
                msg, framing = item
                if not framing:
                    break
                if not thread.is_alive():
                    break
                self._client_framing = framing
                if not self._server_framing_seen:
                    self._server_framing = framing
                try:
                    self._handle_client_message(msg, child_stdin, client_out)
                except BrokenPipeError:
                    raise
                except (ShadowbrakeError, OSError) as exc:
                    failed = True
                    req_id = msg.get("id") if isinstance(msg, dict) else None
                    label = "Audit log failure" if isinstance(exc, AuditLogError) else "Error"
                    if not (isinstance(msg, dict) and "id" not in msg):
                        self._reply(
                            client_out,
                            _error_response(
                                req_id if _valid_id(req_id) else None,
                                f"{label}: {exc}",
                                INTERNAL_ERROR,
                            ),
                        )
                    break
        except BrokenPipeError:
            pass
        except _Terminated as exc:
            terminated = exc.signum
        finally:
            restore()
            with contextlib.suppress(OSError):
                child_stdin.close()
            if terminated is not None:
                _signal_child(child, kill=False)
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _signal_child(child, kill=False)
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:  # pragma: no cover
                    _signal_child(child, kill=True)
                    child.wait()
            thread.join(timeout=2)
            if not thread.is_alive():
                with contextlib.suppress(OSError):
                    child_stdout.close()
            with self._pending_lock:
                leftover = list(self._pending.values())
                self._pending.clear()
            self._abandon_batches()
            for meta in leftover:
                with contextlib.suppress(AuditLogError, OSError):
                    self._log(**meta, outcome="error", error="server exited before responding")
        if terminated is not None:
            return 128 + terminated
        if failed or self._server_failed:
            return 1
        code = child.returncode or 0
        return 128 - code if code < 0 else code

    def _abandon_batches(self) -> None:
        with self._pending_lock:
            for req_id, (batch, index) in list(self._batched.items()):
                batch.replies[index] = _error_response(
                    req_id, "server exited before responding", INTERNAL_ERROR
                )
                batch.waiting -= 1
                batch.sealed = True
                with contextlib.suppress(OSError, ValueError):
                    self._flush_batch(batch)
            self._batched.clear()


class _Terminated(BaseException):
    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum


def _install_signal_handlers() -> Any:
    if threading.current_thread() is not threading.main_thread():
        return lambda: None

    def handler(signum: int, frame: Any) -> None:
        raise _Terminated(signum)

    names = ("SIGTERM", "SIGHUP")
    previous: list[tuple[int, Any]] = []
    for name in names:
        signum = getattr(signal, name, None)
        if signum is not None:
            previous.append((signum, signal.signal(signum, handler)))

    def restore() -> None:
        for signum, old in previous:
            signal.signal(signum, old)

    return restore


def _signal_child(child: subprocess.Popen[bytes], *, kill: bool) -> None:
    if os.name == "posix":
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(child.pid, signal.SIGKILL if kill else signal.SIGTERM)
    elif kill:  # pragma: no cover
        child.kill()
    else:  # pragma: no cover
        child.terminate()


def run_mcp_proxy(command: list[str], **kwargs: Any) -> int:
    """Convenience wrapper around MCPShadowProxy.run()."""
    return MCPShadowProxy(command, **kwargs).run()
