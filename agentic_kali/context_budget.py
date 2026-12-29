"""Context-window budget + automatic compaction at 85% of the model's context.

Every LLM call that flows through :class:`agentic_kali.models_gateway.ModelRouter`
passes through this guard, so the main chat agent, the chief/unified/defender
planners, web/recon sub-agents and any nested sub-agents share the same
behaviour: when a prompt reaches 85% of the active model's context window, older
messages are summarized and the prompt is shrunk to fit.

The compaction is deterministic and allocation-light (O(messages) scans, no
network call), so it cannot recurse, time out or fail a planner deadline.
"""

from __future__ import annotations

import json
from typing import Any

DEFAULT_COMPACT_THRESHOLD = 0.85
DEFAULT_CONTEXT_FALLBACK = 128_000
DEFAULT_KEEP_RATIO = 0.35


def estimate_text_tokens(text: str) -> int:
    """Cheap, conservative token estimate.

    ASCII/code averages ~4 chars per token; non-ASCII text (CJK, emoji, ...)
    is often 1 token per character, so count it conservatively to avoid
    under-estimating a prompt and blowing past the 85% threshold.
    """
    if not text:
        return 0
    non_ascii = sum(1 for ch in text if ord(ch) >= 128)
    ascii_chars = len(text) - non_ascii
    return max(1, (ascii_chars + 3) // 4 + non_ascii)


def _content_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    try:
        return json.dumps(content, ensure_ascii=False, default=str)
    except Exception:
        return str(content)


def message_tokens(message: dict) -> int:
    if not isinstance(message, dict):
        return estimate_text_tokens(str(message))
    total = 4  # role + framing overhead
    total += estimate_text_tokens(_content_text(message.get("content")))
    if message.get("tool_calls"):
        try:
            total += estimate_text_tokens(
                json.dumps(message["tool_calls"], ensure_ascii=False, default=str))
        except Exception:
            total += estimate_text_tokens(str(message["tool_calls"]))
    if message.get("name"):
        total += 2
    return total


def estimate_messages_tokens(messages, tools=None) -> int:
    """Estimated prompt tokens for a message list (+ optional tool schemas)."""
    total = sum(message_tokens(m) for m in (messages or []))
    if tools:
        try:
            total += estimate_text_tokens(
                json.dumps(tools, ensure_ascii=False, default=str))
        except Exception:
            total += estimate_text_tokens(str(tools))
    return total


def context_window_of(provider=None, health_caps=None) -> int:
    """Best-known context window for a provider (health caps > hint > 0)."""
    for caps in (health_caps, getattr(provider, "caps", None)):
        try:
            window = int(getattr(caps, "context_window", 0) or 0) if caps is not None else 0
        except Exception:
            window = 0
        if window > 0:
            return window
    try:
        return int(getattr(provider, "context_window_hint", 0) or 0)
    except Exception:
        return 0


def _clip(text: str, limit: int) -> str:
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text
    if limit <= 24:
        return text[:limit]
    head = max(8, int(limit * 0.7))
    tail = max(4, limit - head - 8)
    return text[:head] + " …[trimmed]… " + text[-tail:]


def _clip_middle(text: str, limit: int) -> str:
    """Keep head + tail of a long string (never cut a JSON-ish tail silently)."""
    if len(text) <= limit:
        return text
    limit = max(32, int(limit))
    head = max(16, int(limit * 0.65))
    tail = max(8, limit - head - 20)
    return text[:head] + "\n…[trimmed for context budget]…\n" + text[-tail:]


def _tool_names(message: dict) -> str:
    calls = message.get("tool_calls") or []
    names: list[str] = []
    for call in calls:
        if not isinstance(call, dict):
            continue
        fn = call.get("function") if isinstance(call.get("function"), dict) else {}
        name = str(fn.get("name") or call.get("name") or "").strip()
        if name:
            names.append(name)
    return ",".join(names[:6])


def _summary_text(older: list[dict], max_chars: int) -> str:
    if not older:
        return ""
    lines = ["[Auto-compacted context at the 85% threshold — "
             f"{len(older)} earlier message(s) summarized]"]
    sample = older[-30:]
    if len(older) > len(sample):
        lines.append(f"- … {len(older) - len(sample)} earlier message(s) omitted …")
    for msg in sample:
        role = str(msg.get("role") or "?")
        tool_names = _tool_names(msg)
        text = _clip(_content_text(msg.get("content")), 360)
        tag = f"{role}({tool_names})" if tool_names else role
        lines.append(f"- {tag}: {text}" if text else f"- {tag}")
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[: max(0, max_chars - 32)].rstrip() + "\n- …[summary truncated]"
    return text


def _safe_tail(rest: list[dict], keep_budget: int) -> tuple[list[dict], int]:
    """Pick the newest messages that fit the keep budget without orphaning tool results."""
    if not rest:
        return [], 0
    tail: list[dict] = []
    acc = 0
    cut = len(rest)
    for idx in range(len(rest) - 1, -1, -1):
        tokens = message_tokens(rest[idx])
        if tail and acc + tokens > keep_budget:
            break
        acc += tokens
        cut = idx
        tail.insert(0, rest[idx])
    # A tail must never start with a tool result: its assistant tool_call would be
    # summarized away and providers reject orphaned tool_call_id messages. Walk
    # backwards to include the matching assistant tool_calls message even if that
    # exceeds the soft keep budget.
    if cut < len(rest) and rest[cut].get("role") == "tool":
        match = None
        for k in range(cut - 1, -1, -1):
            if rest[k].get("role") == "assistant" and rest[k].get("tool_calls"):
                match = k
                break
            if rest[k].get("role") == "user":
                break
        if match is not None:
            cut = match
        else:
            # Malformed history: drop orphaned tool results rather than send them.
            while cut < len(rest) and rest[cut].get("role") == "tool":
                cut += 1
    tail = rest[cut:]
    if not tail:
        # Fallback: last safe block (assistant tool_calls + results, or final message).
        k = len(rest) - 1
        while k > 0 and rest[k].get("role") == "tool":
            k -= 1
        if rest[k].get("role") == "tool":
            # Only orphaned tool results exist — drop them instead of sending invalid history.
            return [], len(rest)
        tail = rest[k:]
        cut = k
    return tail, cut


def _shrink_to_budget(messages: list[dict], budget_tokens: int) -> list[dict]:
    """Last-resort deterministic shrink (huge system prompt / single giant message)."""
    msgs = list(messages)
    budget = max(64, int(budget_tokens))
    floor_chars = 240
    for _ in range(80):
        total = sum(message_tokens(m) for m in msgs)
        if total <= budget:
            break
        idx = max(range(len(msgs)), key=lambda i: len(_content_text(msgs[i].get("content"))))
        content = _content_text(msgs[idx].get("content"))
        if len(content) <= floor_chars:
            break
        ratio = min(0.85, max(0.25, 1.0 - (budget / max(1, total))))
        new_len = max(floor_chars, int(len(content) * (1.0 - ratio)))
        msgs = list(msgs)
        msgs[idx] = dict(msgs[idx])
        msgs[idx]["content"] = _clip_middle(content, new_len)
    if sum(message_tokens(m) for m in msgs) > budget and len(msgs) > 3:
        systems = [m for m in msgs if m.get("role") == "system"]
        rest = [m for m in msgs if m.get("role") != "system"]
        if rest:
            k = len(rest) - 1
            while k > 0 and rest[k].get("role") == "tool":
                k -= 1
            # Never keep an orphaned tool result without its assistant tool_calls.
            if rest[k].get("role") == "tool":
                while k < len(rest) - 1 and rest[k].get("role") == "tool":
                    k += 1
            msgs = systems + rest[k:]
    return msgs


def compact_messages(messages, *, context_window: int, threshold: float = DEFAULT_COMPACT_THRESHOLD,
                     tools=None, keep_ratio: float = DEFAULT_KEEP_RATIO) -> tuple[list[dict], dict]:
    """Return (possibly compacted messages, info dict). Input list is not mutated."""
    msgs = [dict(m) if isinstance(m, dict) else {"role": "user", "content": str(m)}
            for m in (messages or [])]
    window = max(1, int(context_window or 0))
    threshold = max(0.1, min(1.0, float(threshold or DEFAULT_COMPACT_THRESHOLD)))
    limit = max(1, int(window * threshold))
    before = estimate_messages_tokens(msgs, tools)
    info = {"compacted": False, "before_tokens": before, "after_tokens": before,
            "context_window": window, "threshold": threshold, "limit_tokens": limit,
            "messages_before": len(msgs), "messages_after": len(msgs), "summarized": 0}
    if before < limit:
        return msgs, info

    systems: list[dict] = []
    rest = list(msgs)
    while rest and rest[0].get("role") == "system":
        systems.append(rest.pop(0))

    # Cap system prompt(s) so they can never eat the whole window by themselves.
    sys_budget = max(256, int(window * 0.40))
    sys_tokens = sum(message_tokens(m) for m in systems)
    if sys_tokens > sys_budget and systems:
        share = max(128, sys_budget // max(1, len(systems)))
        for i, m in enumerate(systems):
            text = _content_text(m.get("content"))
            if len(text) > share * 4:
                systems[i] = dict(m)
                systems[i]["content"] = _clip_middle(text, share * 4)

    # Keep recent context in ~35% of the window, summarize older turns, target 65%.
    keep_budget = max(64, int(window * max(0.15, min(0.5, float(keep_ratio)))))
    tail, cut = _safe_tail(rest, keep_budget)
    older = rest[:cut]
    summary_budget = max(128, int(window * 0.15))
    summary = _summary_text(older, max_chars=summary_budget * 4)

    new_msgs = list(systems)
    if summary:
        new_msgs.append({"role": "system", "content": summary})
    new_msgs.extend(tail)

    target = max(128, int(window * max(0.35, min(0.70, threshold - 0.15))))
    tool_tokens = estimate_messages_tokens([], tools)
    msg_budget = max(64, target - tool_tokens)
    new_msgs = _shrink_to_budget(new_msgs, msg_budget)

    after = estimate_messages_tokens(new_msgs, tools)
    info.update({"compacted": True, "after_tokens": after,
                 "messages_after": len(new_msgs), "summarized": len(older)})
    return new_msgs, info
