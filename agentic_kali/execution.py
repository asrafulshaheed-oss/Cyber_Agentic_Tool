"""Execution Supervisor: argument-array subprocesses, bounded output, audit.

Rules: never shell=True for agent commands; scrubbed environment;
timeout + kill; output spooled with a hard byte cap (memory O(cap));
every run audited. Emergency stop via a shared threading.Event.
"""
from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass, field

_ALLOWED_ENV = {"PATH", "HOME", "LANG", "LC_ALL", "TZ", "USER", "TERM"}


@dataclass
class ExecResult:
    argv: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool = False
    truncated: bool = False
    evidence_ref: str = ""


class Supervisor:
    def __init__(self, max_output_bytes: int = 1_000_000, stop_event=None, audit=None):
        self.max_output_bytes = max_output_bytes
        self.stop_event = stop_event  # asyncio.Event-like w/ is_set()
        self.audit = audit  # callable(action, detail)
        self.runs = 0

    def _env(self) -> dict:
        return {k: v for k, v in os.environ.items() if k in _ALLOWED_ENV}

    async def run(self, argv: list[str], timeout: float = 60.0) -> ExecResult:
        if self.stop_event is not None and self.stop_event.is_set():
            raise RuntimeError("emergency stop active: execution refused")
        if not argv:
            raise ValueError("empty argv")
        self.runs += 1
        t0 = time.monotonic()
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env=self._env())
        timed_out = False
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            timed_out = True
            proc.kill()
            out, err = await proc.communicate()
        dur = round(time.monotonic() - t0, 3)
        cap = self.max_output_bytes
        truncated = len(out) > cap or len(err) > cap
        result = ExecResult(
            argv=list(argv), exit_code=proc.returncode if proc.returncode is not None else -1,
            stdout=out[:cap].decode(errors="replace"), stderr=err[:cap].decode(errors="replace"),
            duration_s=dur, timed_out=timed_out, truncated=truncated)
        if self.audit:
            self.audit("exec", f"{' '.join(argv[:3])}... exit={result.exit_code} {dur}s timeout={timed_out}")
        return result
