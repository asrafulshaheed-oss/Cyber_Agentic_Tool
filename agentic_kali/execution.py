"""Execution Supervisor: argument-array subprocesses inside the native sandbox.

Rules: never shell=True for agent commands; scrubbed environment; bounded
output (O(cap) memory); timeout + process-group kill; every run audited;
emergency stop via a shared threading.Event.  All executions are routed
through ``agentic_kali.sandbox.SandboxRunner`` — there is no direct spawn path.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass

from .sandbox import SandboxLimits, SandboxResult, SandboxRunner

_ALLOWED_ENV = {"PATH", "HOME", "LANG", "LC_ALL", "TZ", "USER", "TERM"}

# Backwards-compatible alias: the result shape is a superset of the old one.
ExecResult = SandboxResult


class Supervisor:
    def __init__(self, max_output_bytes: int = 1_000_000, stop_event=None, audit=None,
                 sandbox: SandboxRunner | None = None, runs_root=None, backend: str | None = None,
                 tools_root=None, limits: SandboxLimits | None = None, tool_manager=None,
                 traffic=None):
        self.max_output_bytes = max_output_bytes
        self.stop_event = stop_event  # asyncio.Event-like w/ is_set()
        self.audit = audit  # callable(action, detail)
        self.tool_manager = tool_manager
        self.traffic = traffic  # TrafficStore for raw stdout/stderr blob + trace rows
        self.runs = 0
        self.sandbox = sandbox or SandboxRunner(
            runs_root=runs_root, max_output_bytes=max_output_bytes, backend=backend,
            tools_root=tools_root or (getattr(tool_manager, "root", None) if tool_manager else None),
            limits=limits)

    def _env(self) -> dict:
        return {k: v for k, v in os.environ.items() if k in _ALLOWED_ENV}

    def _persist_trace(self, argv: list[str], result: SandboxResult, trace: dict,
                       start_ts: float, end_ts: float) -> str:
        """Persist one execution trace + raw stdout/stderr blobs (masked)."""
        traffic = self.traffic
        if traffic is None:
            return ""
        try:
            from .traffic import _to_bytes, mask_body
            ct_out = "text/plain; charset=utf-8"
            out_b = _to_bytes(mask_body(_to_bytes(result.stdout), ct_out))
            err_b = _to_bytes(mask_body(_to_bytes(result.stderr), ct_out))
            out_sha, out_path = traffic.blobs.put(out_b, ct_out)
            err_sha, err_path = traffic.blobs.put(err_b, ct_out)
            store = traffic.store
            store.register_blob(out_sha, out_path, len(out_b), ct_out)
            store.register_blob(err_sha, err_path, len(err_b), ct_out)
            status = "timeout" if result.timed_out else ("ok" if result.exit_code == 0 else "error")
            tool = str(trace.get("tool") or argv[0])
            preview = (result.stdout or result.stderr or "")[:4000]
            tid = store.add_trace(
                trace.get("aid", ""), task_id=trace.get("task_id", ""),
                worker=trace.get("worker", "worker"), kind=trace.get("kind", "tool"),
                tool=tool, argv=argv, target=str(trace.get("target", "")), status=status,
                exit_code=result.exit_code, start_ts=start_ts, end_ts=end_ts,
                stdout_ref=out_path, stderr_ref=err_path, stdout_sha=out_sha,
                stderr_sha=err_sha, preview=preview,
                parent_trace_id=trace.get("parent_trace_id", ""),
                meta={"backend": result.backend, "duration_s": result.duration_s,
                      "timed_out": result.timed_out, "truncated": result.truncated,
                      "network": result.network, "intent_id": trace.get("intent_id", "")})
            return tid
        except Exception:
            return ""

    async def run(self, argv: list[str], timeout: float = 60.0, *, network: bool = False,
                  env: dict | None = None, workspace=None, tool_names: list[str] | None = None,
                  trace: dict | None = None) -> SandboxResult:
        if self.stop_event is not None and self.stop_event.is_set():
            raise RuntimeError("emergency stop active: execution refused")
        if not argv:
            raise ValueError("empty argv")
        argv = [str(a) for a in argv]
        self.runs += 1
        t0 = time.monotonic()
        # Per-task PATH: managed portable tool bin dirs (mapped into the active
        # sandbox view) prepended to the system path. The task's declared tool
        # set narrows it; no PATH from the caller's shell leaks in.
        run_env = dict(env or {})
        if self.tool_manager is not None:
            try:
                backend = self.sandbox.backend()
                names = list(tool_names) if tool_names is not None else None
                run_env = self.tool_manager.sandbox_env(names, backend=backend, extra=run_env)
            except Exception:
                pass
        result = await self.sandbox.run(
            argv, timeout=timeout, network=network, env=run_env, workspace=workspace,
            max_output_bytes=self.max_output_bytes, cwd_label=str(argv[0]).rsplit("/", 1)[-1])
        if result.backend == "failed":
            msg = result.error or "failed to start sandboxed process"
            if "No such file" in msg or "not found" in msg:
                raise FileNotFoundError(msg)
            raise RuntimeError(f"sandbox execution failed: {msg}")
        dur = result.duration_s if result.duration_s else round(time.monotonic() - t0, 3)
        if trace and self.traffic is not None:
            result.trace_id = self._persist_trace(argv, result, trace, t0, time.monotonic())
        if self.audit:
            self.audit("exec", f"{' '.join(str(a) for a in argv[:3])}... exit={result.exit_code} "
                               f"{dur}s timeout={result.timed_out} backend={result.backend}")
        return result
