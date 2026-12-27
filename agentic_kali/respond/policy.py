"""Autonomy policy, kill switch, blast-radius and red/blue separation.

Default posture is OBSERVE-ONLY (no autonomous response). Operator-controlled
levels per asset class:

  observe_only          read-only monitoring; every response is a recommendation
  approve_each          SAFE and CAUTION actions wait in the approval queue
  autonomous_low_risk   SAFE actions may execute autonomously when confidence
                        >= threshold, within blast radius, and kill switch is off;
                        CAUTION still requires explicit approval.

The kill switch is independent of the LLM: when engaged, only read-only
observability actions (notify/snapshot/raise/open) may run; everything that
changes state is refused and the platform reverts to observe-only.
"""
from __future__ import annotations

from dataclasses import dataclass

from .risk import CAUTION, DESTRUCTIVE, OBSERVE_ONLY_ACTIONS, SAFE

LEVELS = ("observe_only", "approve_each", "autonomous_low_risk")
_DEFAULT_POLICY = {"asset_class": "default", "level": "observe_only",
                   "confidence_threshold": 0.8, "blast_radius": 1,
                   "rapid_containment": 0}


@dataclass
class PolicyDecision:
    decision: str  # allow | needs_approval | recommend | refuse
    reason: str
    level: str = "observe_only"
    kill_switch: bool = False

    def to_dict(self) -> dict:
        return {"decision": self.decision, "reason": self.reason,
                "level": self.level, "kill_switch": self.kill_switch}


class AutonomyPolicy:
    def __init__(self, store, *, asset_class: str = "default"):
        self.store = store
        self.asset_class = asset_class or "default"

    def policy_for(self, asset_class: str | None = None) -> dict:
        cls = asset_class or self.asset_class or "default"
        if self.store is None:
            return dict(_DEFAULT_POLICY, asset_class=cls)
        try:
            pol = self.store.get_autonomy_policy(cls)
        except Exception:
            return dict(_DEFAULT_POLICY, asset_class=cls)
        # Asset classes without an explicit policy inherit the "default" policy
        # (which itself defaults to observe-only).
        if cls != "default" and not pol.get("updated"):
            try:
                base = self.store.get_autonomy_policy("default")
                return dict(base, asset_class=cls)
            except Exception:
                pass
        return pol

    def set_policy(self, level: str, *, asset_class: str | None = None,
                   confidence_threshold: float | None = None, blast_radius: int | None = None,
                   rapid_containment: bool | None = None, actor: str = "operator") -> dict:
        cls = asset_class or self.asset_class or "default"
        cur = self.policy_for(cls)
        p = self.store.set_autonomy_policy(
            cls, level,
            confidence_threshold=float(cur.get("confidence_threshold", 0.8)
                                       if confidence_threshold is None else confidence_threshold),
            blast_radius=int(cur.get("blast_radius", 1) if blast_radius is None else blast_radius),
            rapid_containment=bool(cur.get("rapid_containment", 0)
                                   if rapid_containment is None else rapid_containment),
            actor=actor)
        if self.store is not None:
            self.store.append_audit(actor, "autonomy_policy_set", cls,
                                    f"level={p.get('level')} threshold={p.get('confidence_threshold')} "
                                    f"blast_radius={p.get('blast_radius')}",
                                    detail=p)
        return p

    def decide(self, risk, *, confidence: float = 1.0, asset_class: str | None = None,
               target_count: int = 1, simulation: bool = False,
               pre_approved: bool = False, approved: bool = False) -> PolicyDecision:
        """Decide whether a classified response action may run.

        ``risk`` is a ``respond.risk.RiskDecision``. The kill switch and the
        scope invariant (checked by the executor before this) cannot be
        bypassed by urgency, LLM output, or pre-approval flags.
        """
        kill = bool(self.store.kill_switch_engaged()) if self.store is not None else False
        pol = self.policy_for(asset_class)
        level = str(pol.get("level") or "observe_only")
        action = str(getattr(risk, "action", "") or "")
        tier = str(getattr(risk, "level", DESTRUCTIVE))

        if simulation:
            # Red/blue separation: a red-team simulation never triggers real containment.
            return PolicyDecision("recommend", "simulation context: no real response action executed",
                                  level, kill)
        if tier == DESTRUCTIVE:
            return PolicyDecision("refuse", "DESTRUCTIVE action: human-only recommendation", level, kill)
        if kill:
            if action in OBSERVE_ONLY_ACTIONS:
                return PolicyDecision("allow", "kill switch engaged: read-only observability only",
                                      level, kill)
            return PolicyDecision("refuse", "kill switch engaged (observe-only): state-changing action paused",
                                  level, kill)
        if tier == CAUTION:
            if approved:
                return PolicyDecision("allow", "CAUTION action explicitly approved by operator", level, kill)
            return PolicyDecision("needs_approval", "CAUTION action requires explicit operator approval",
                                  level, kill)
        # SAFE
        threshold = float(pol.get("confidence_threshold", 0.8) or 0.8)
        blast = int(pol.get("blast_radius", 1) or 1)
        if confidence < threshold and not approved:
            return PolicyDecision("recommend",
                                  f"confidence {confidence:.2f} below threshold {threshold:.2f}: propose only",
                                  level, kill)
        if int(target_count or 1) > blast and not approved:
            return PolicyDecision("needs_approval",
                                  f"blast radius {target_count} exceeds policy limit {blast}",
                                  level, kill)
        if level == "observe_only":
            return PolicyDecision("recommend", "observe-only posture: response proposed, not executed",
                                  level, kill)
        if level == "approve_each":
            if approved:
                return PolicyDecision("allow", "SAFE action approved by operator", level, kill)
            if bool(pol.get("rapid_containment")) and confidence >= max(threshold, 0.9):
                return PolicyDecision("allow", "pre-approved rapid containment (SAFE) within policy",
                                      level, kill)
            return PolicyDecision("needs_approval", "approve-each posture: SAFE action queued for approval",
                                  level, kill)
        # autonomous_low_risk
        return PolicyDecision("allow", "autonomous-low-risk policy permits SAFE action", level, kill)

    # -- kill switch ------------------------------------------------------
    def engage_kill_switch(self, actor: str = "operator", reason: str = "operator engaged") -> dict:
        return self.store.set_kill_switch(True, actor=actor, reason=reason)

    def release_kill_switch(self, actor: str = "operator", reason: str = "operator released") -> dict:
        return self.store.set_kill_switch(False, actor=actor, reason=reason)

    def kill_switch_engaged(self) -> bool:
        return bool(self.store.kill_switch_engaged()) if self.store is not None else False
