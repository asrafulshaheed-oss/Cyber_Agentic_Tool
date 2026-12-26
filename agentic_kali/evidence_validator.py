"""Independent Evidence Validator.

A finding is only promoted to ``verified`` when an independent validator can
prove it from durable artefacts — never because an agent/LLM claims it:

1. the finding exists and has at least one linked evidence row;
2. every evidence row that points at raw bytes re-hashes clean (tamper check);
3. the evidence is bound to a recorded exchange via ``trace_id`` (and the
   exchange's response/request digest matches the evidence digest);
4. the exact recorded request is replayed through the scope/egress-controlled
   client and the response status/body matches the stored proof (or still
   contains the recorded proof markers).

The verdict is structured and is persisted as a trace so operators can audit
why a finding was accepted or rejected.  Any missing artefact fails closed.
"""
from __future__ import annotations

import time


class EvidenceValidator:
    """Fail-closed, replay-based validation of a finding's evidence chain."""

    @staticmethod
    async def validate(traffic, ctx, finding_id: str, *, max_replays: int = 3) -> dict:
        t0 = time.time()
        store = getattr(ctx, "store", None)
        out: dict = {
            "finding_id": finding_id, "verified": False, "checks": {}, "reasons": [],
            "evidence_ids": [], "trace_ids": [], "replays": [], "requests": 0,
            "validated_at": t0,
        }
        if store is None or traffic is None:
            out["reasons"].append("store or traffic layer unavailable")
            return out
        f = store.get_finding(finding_id)
        if not f:
            out["reasons"].append("finding not found")
            return out
        evs = store.finding_evidence(finding_id)
        out["checks"]["evidence_rows"] = len(evs)
        out["evidence_ids"] = [e.get("id") for e in evs if e.get("id")]
        if not evs:
            out["reasons"].append("no evidence rows linked to finding")
            return out
        replayable: list[tuple[dict, dict]] = []
        hashes_ok = 0
        hashes_bad = 0
        for ev in evs:
            sha = ev.get("sha256") or ""
            path = ev.get("path") or ""
            if sha and path:
                if traffic.blobs.verify(sha):
                    hashes_ok += 1
                else:
                    hashes_bad += 1
                    out["reasons"].append(f"tampered or missing evidence blob {sha[:16]}")
                    continue
            tid = ev.get("trace_id") or ""
            if not tid:
                out["reasons"].append(f"evidence {ev.get('id')} has no trace_id binding")
                continue
            exs = store.exchanges_for_trace(tid)
            matched = [ex for ex in exs
                       if (not sha or ex.get("resp_sha") == sha or ex.get("req_sha") == sha)]
            if not matched and exs and not sha:
                matched = exs
            if not matched:
                out["reasons"].append(f"evidence {ev.get('id')} trace has no matching recorded exchange")
                continue
            for ex in matched:
                replayable.append((ev, ex))
                if ex.get("id") not in out["trace_ids"]:
                    out["trace_ids"].append(ex.get("id"))
        out["checks"]["hashes_ok"] = hashes_ok
        out["checks"]["hashes_bad"] = hashes_bad
        out["checks"]["exchange_bound"] = bool(replayable)
        if hashes_bad:
            return out
        if not replayable:
            out["reasons"].append("no replayable evidence (trace_id + recorded exchange required)")
            return out

        from .traffic import replay_exchange
        detail = f.get("detail") or {}
        markers = [str(x) for x in (detail.get("payload"), detail.get("param"))
                   if x and len(str(x)) >= 3]
        reproduced = False
        replays: list[dict] = []
        for _ev, ex in replayable[:max_replays]:
            try:
                rp = await replay_exchange(traffic, ctx, ex["id"],
                                           assessment_id=f.get("assessment_id") or "")
            except Exception as e:
                replays.append({"original_exchange": ex["id"],
                                "error": f"{type(e).__name__}: {e}"})
                continue
            replays.append(rp)
            if not rp.get("error") and rp.get("same_status"):
                if rp.get("same_body"):
                    reproduced = True
                elif markers:
                    try:
                        full = traffic.exchange_full(rp.get("exchange_id") or "")
                        body = full.get("resp_body") or ""
                        if any(m in body for m in markers):
                            reproduced = True
                    except Exception:
                        pass
            if reproduced:
                break
        out["replays"] = [{k: v for k, v in rp.items() if k != "request_body"}
                          for rp in replays]
        out["requests"] = len(replays)
        out["checks"]["replay_reproduced"] = reproduced
        if not reproduced:
            out["reasons"].append("reproduction did not match the recorded proof")
        out["verified"] = bool(
            out["checks"]["evidence_rows"] > 0 and hashes_bad == 0
            and out["checks"]["exchange_bound"] and reproduced)
        out["validated_at"] = time.time()
        return out
