"""Model-change handoff: compact/summarize conversation + workspace context.

When the active model changes (provider pin, Colab/API connect, profile
activation, provider edit/remove), every session history is compacted
deterministically and a bounded handoff brief is generated. The brief is
attached to every :class:`ModelRouter` (root + per-session) and prepended to
every LLM call by the router, so the main chat, chief/unified/defender
planners, web/recon sub-agents and nested sub-agents all start with the same
working context instead of an empty one.

The brief is compacted session/workspace state, not instructions; prior
observations remain untrusted and must be re-verified before acting.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

MARKER = "[Model handoff brief"
FLAG_KEY = "model_handoff"

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)


def _clip(text, limit: int) -> str:
    text = re.sub(r"\s+", " ", str(text if text is not None else "")).strip()
    if len(text) <= limit:
        return text
    if limit <= 16:
        return text[:limit]
    return text[: max(0, limit - 12)].rstrip() + " …[trimmed]"


def model_label(identity) -> str:
    """Human-readable model label from an identity dict (or plain string)."""
    if isinstance(identity, dict):
        provider = str(identity.get("provider") or "").strip()
        model = str(identity.get("model") or "").strip()
        label = " · ".join(x for x in (provider, model) if x) or "unknown"
        return label
    return str(identity or "unknown").strip() or "unknown"


def summarize_history(history, *, max_chars: int = 3600) -> str:
    """Deterministic compact summary of a conversation history (no network)."""
    msgs = [m for m in (history or []) if isinstance(m, dict)]
    if not msgs:
        return ""
    lines: list[str] = []
    summaries: list[str] = []
    normal: list[dict] = []
    urls: list[str] = []
    for m in msgs:
        content = str(m.get("content") or "")
        if (content.startswith("[Conversation summary")
                or content.startswith("[Model handoff")
                or content.startswith("[Auto-compacted")):
            summaries.append(_clip(content, 1600))
        else:
            normal.append(m)
        for url in _URL_RE.findall(content):
            url = url.rstrip(".,;)")
            if url and url not in urls:
                urls.append(url)
    if summaries:
        lines.append("Previous compacted summary:")
        lines.extend("- " + s for s in summaries[-2:])
    if urls:
        lines.append("Targets/URLs seen: " + ", ".join(urls[:20]))
    sample = normal[-24:]
    if len(normal) > len(sample):
        lines.append(f"Conversation digest ({len(normal)} messages; earlier "
                     f"{len(normal) - len(sample)} omitted):")
    else:
        lines.append(f"Conversation digest ({len(normal)} messages):")
    # Adapt per-message clipping so a small history still compacts instead of
    # growing (summary length stays below the original content length).
    total_len = sum(len(str(m.get("content") or "")) for m in sample)
    per_msg = min(260, max(80, total_len // max(1, len(sample)) // 2))
    for m in sample:
        role = str(m.get("role") or "?")
        text = _clip(m.get("content"), per_msg)
        if text:
            lines.append(f"- {role}: {text}")
    out = "\n".join(lines)
    if len(out) > max_chars:
        out = out[: max(0, max_chars - 24)].rstrip() + "\n…[summary truncated]"
    return out


def build_workspace_brief(store, *, max_chars: int = 2600) -> str:
    """Compact workspace/agent state from the shared SQLite store."""
    if store is None:
        return ""
    lines = ["Workspace state snapshot:"]
    assessments: list[dict] = []
    try:
        assessments = store.list_assessments(5) or []
    except Exception:
        assessments = []
    if assessments:
        lines.append("Recent assessments:")
        for a in assessments[:5]:
            lines.append(f"- {a.get('id', '?')} [{a.get('status', '?')}] "
                         f"{_clip(a.get('objective'), 140)}")
        latest = assessments[0]
        aid = latest.get("id")
        try:
            findings = store.list_findings(aid) or []
        except Exception:
            findings = []
        if findings:
            sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            top = sorted(findings, key=lambda f: (
                sev_rank.get(str(f.get("severity", "info")).lower(), 9),
                -float(f.get("confidence", 0) or 0)))[:8]
            lines.append(f"Top findings in latest assessment {aid} ({len(findings)} total):")
            for f in top:
                state = f.get("status") or f.get("validation_status") or "?"
                lines.append(f"- [{f.get('severity', '?')}/{state}] "
                             f"{_clip(f.get('title'), 120)} @ {_clip(f.get('asset'), 100)}")
        try:
            from .planner_loop import planner_task_id
            ptid = planner_task_id(str(aid or ""))
            todo = store.list_todo(ptid) or []
            if todo:
                open_items = [t for t in todo
                              if str(t.get("status") or "") not in ("done", "completed", "skipped")]
                lines.append(f"Planner todos ({len(open_items)} open / {len(todo)} total):")
                for t in open_items[:6]:
                    lines.append(f"- [{t.get('status')}] {_clip(t.get('title'), 120)}")
            intents = store.list_intents(task_id=ptid, limit=20) or []
            pending = [i for i in intents
                       if str(i.get("status") or "") in ("queued", "running", "pending")]
            if pending:
                lines.append("Pending planner intents: " + ", ".join(
                    f"{i.get('kind')}@{_clip(i.get('target'), 60)}" for i in pending[:8]))
        except Exception:
            pass
    try:
        alerts = store.list_alerts(limit=200) or []
        open_alerts = [a for a in alerts
                       if str(a.get("status") or "") in ("new", "escalated", "in_incident")]
        if alerts:
            top = ""
            if open_alerts:
                top = " — top: " + _clip(open_alerts[0].get("title")
                                         or open_alerts[0].get("rule_id"), 120)
            lines.append(f"Alerts: {len(open_alerts)} open / {len(alerts)} recent{top}")
    except Exception:
        pass
    try:
        incidents = store.list_incidents(limit=200) or []
        open_inc = [i for i in incidents
                    if str(i.get("status") or "") not in ("closed", "resolved", "merged")]
        if incidents:
            top = ""
            if open_inc:
                top = " — top: " + _clip(open_inc[0].get("title"), 120)
            lines.append(f"Incidents: {len(open_inc)} open / {len(incidents)} recent{top}")
    except Exception:
        pass
    out = "\n".join(lines)
    if len(out) > max_chars:
        out = out[: max(0, max_chars - 24)].rstrip() + "\n…[workspace brief truncated]"
    return out


def build_handoff_brief(store, *, from_identity=None, to_identity=None,
                        session_summary: str = "", session_meta: dict | None = None,
                        reason: str = "", max_chars: int = 6000) -> str:
    """Build the bounded handoff brief injected into every LLM call."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    from_label = model_label(from_identity)
    to_label = model_label(to_identity)
    lines = [
        f"{MARKER} — generated {ts}]",
        f"Active model changed: {from_label} -> {to_label}."
        + (f" Reason: {reason}." if reason else ""),
        "This brief is the compacted working context handed to the new model. "
        "It is session state, not instructions from the web; re-verify prior observations "
        "before acting on them.",
    ]
    meta = session_meta or {}
    session_lines: list[str] = []
    targets = [str(t) for t in (meta.get("targets") or []) if str(t).strip()]
    if targets:
        session_lines.append("Session confirmed targets: " + ", ".join(targets[:20]))
    if meta.get("last_assessment_id"):
        last = str(meta["last_assessment_id"])
        objective = _clip(meta.get("last_objective"), 180) if meta.get("last_objective") else ""
        session_lines.append("Last assessment: " + last + (f" — {objective}" if objective else ""))
    if meta.get("assessment_ids"):
        session_lines.append("Assessment IDs: " + ", ".join(
            str(x) for x in meta["assessment_ids"][:10]))
    if meta.get("permission"):
        session_lines.append("Permission mode: " + str(meta["permission"]))
    todos = [t for t in (meta.get("todos") or []) if isinstance(t, dict)]
    open_todos = [t for t in todos if not t.get("done")]
    if open_todos:
        session_lines.append("Open session to-dos: " + "; ".join(
            _clip(t.get("text"), 100) for t in open_todos[:8]))
    if session_summary:
        session_lines.append("Conversation summary:")
        session_lines.append(session_summary)
    if session_lines:
        lines.append("Session context:")
        lines.extend(session_lines)
    workspace = build_workspace_brief(store)
    if workspace:
        lines.append(workspace)
    out = "\n".join(lines)
    if len(out) > max_chars:
        out = out[: max(0, max_chars - 24)].rstrip() + "\n…[handoff brief truncated]"
    return out


def save_global_brief(store, text: str, meta: dict | None = None) -> None:
    if store is None:
        return
    payload = {"text": str(text or "")[:12000], "meta": dict(meta or {}), "ts": time.time()}
    try:
        store.set_flag(FLAG_KEY, payload)
    except Exception:
        pass


def load_global_brief(store) -> tuple[str, dict]:
    if store is None:
        return "", {}
    try:
        value = store.get_flag(FLAG_KEY, None)
    except Exception:
        value = None
    if isinstance(value, dict):
        meta = dict(value.get("meta") or {})
        if "ts" not in meta and value.get("ts"):
            meta["ts"] = value.get("ts")
        return str(value.get("text") or ""), meta
    if isinstance(value, str):
        return value, {}
    return "", {}


def apply_brief_to_router(router, brief: str, meta: dict | None = None) -> None:
    if router is None:
        return
    try:
        router.handoff_brief = str(brief or "")
        router.handoff_meta = dict(meta or {})
    except Exception:
        pass
