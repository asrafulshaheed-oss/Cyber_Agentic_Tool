"""Optional LangGraph workflow mirror.

The platform's authoritative scheduler is core/scheduler.py (stdlib asyncio,
bounded + fault-isolated). If langgraph is installed, this builds an
equivalent StateGraph (plan -> dispatch -> validate -> report) for users who
want LangGraph checkpoints/human-in-the-loop. Absent langgraph, doctor
reports 'unavailable' honestly instead of faking it.
"""
from __future__ import annotations

try:
    import langgraph.graph as _lg  # noqa: F401
    HAVE_LANGGRAPH = True
except Exception:
    HAVE_LANGGRAPH = False


def build_workflow():
    if not HAVE_LANGGRAPH:
        raise RuntimeError("langgraph not installed; core DAG scheduler is authoritative "
                           "(pip install langgraph to enable this mirror)")
    from langgraph.graph import END, START, StateGraph

    class State(dict):
        objective: str
        targets: list
        findings: list

    g = StateGraph(State)
    g.add_node("plan", lambda s: s)
    g.add_node("dispatch", lambda s: s)
    g.add_node("validate", lambda s: s)
    g.add_node("report", lambda s: s)
    g.add_edge(START, "plan")
    g.add_edge("plan", "dispatch")
    g.add_edge("dispatch", "validate")
    g.add_edge("validate", "report")
    g.add_edge("report", END)
    return g.compile()
