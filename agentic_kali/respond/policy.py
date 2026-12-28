"""Autonomy policy, kill switch, shadow mode, blast-radius/hourly caps.

Default posture is OBSERVE-ONLY plus SHADOW MODE: even when a policy level
would permit an autonomous state-changing action, the action is only recorded
as a shadow preview until an operator explicitly promotes the asset class to
live for a bounded TTL (``promote_to_live``).  A promotion automatically
expires back to shadow mode, and an operator can revoke it at any time.

Operator-controlled levels per asset class:

  observe_only          read-only monitoring; every response is a recommendation
  approve_each          SAFE and CAUTION actions wait in the approval queue
  autonomous_low_risk   SAFE actions may execute autonomously when confidence
                        >= threshold, within blast radius, and kill switch is off;
                        CAUTION still requires explicit operator approval.

Additional deterministic gates:
  * shadow mode (default ON)      state-changing "allow" becomes "shadow"
                                  preview unless live promotion is active.
  * hourly cap                    autonomous executions per asset class/hour;
                                  exceeding it queues for approval.
  * kill switch                  when engaged, only read-only observability
                                  actions (notify/snapshot/raise/open) may run;
                                  everything that changes state is refused.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from .risk import CAUTION, DESTRUCTIVE, OBSERVE_ONLY_ACTIONS, SAFE

LEVELS = ("observe_only", "approve_each", "autonomous_low_risk")
_DEFAULT_POLICY = {"asset_class": "default", "level": "observe_only",
                   "confidence_threshold": 0.8, "blast_radius": 1,
                   "rapid_containment": 0, "shadow_mode": 1, "hourly_cap": 10,
                   "promoted_at": 0.0, "promoted_by": "", "promotion_expires_at": 0.0,
                   "promotion_reason": ""}


@dataclass
class PolicyDecision:
    decision: str  # allow | shadow | needs_approval | recommend | refuse
    reason: str
    level: str = "observe_only"
    kill_switch: bool = False
    shadow_mode: bool = False

    def to_dict(self) -> dict:
        return {"decision": self.decision, "reason": self.reason,
                "level": self.level, "kill_switch": self.kill_switch,
                "shadow_mode": self.shadow_mode}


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
        # (which itself defaults to observe-only + shadow mode).
        if cls != "default" and not pol.get("updated"):
            try:
                base = self.store.get_autonomy_policy("default")
                return dict(base, asset_class=cls)
            except Exception:
                pass
        for k, v in _DEFAULT_POLICY.items():
            pol.setdefault(k, v)
        return pol

    def set_policy(self, level: str, *, asset_class: str | None = None,
                   confidence_threshold: float | None = None, blast_radius: int | None = None,
                   rapid_containment: bool | None = None, shadow_mode: bool | None = None,
                   hourly_cap: int | None = None, actor: str = "operator") -> dict:
        cls = asset_class or self.asset_class or "default"
        cur = self.policy_for(cls)
        p = self.store.set_autonomy_policy(
            cls, level,
            confidence_threshold=float(cur.get("confidence_threshold", 0.8)
                                       if confidence_threshold is None else confidence_threshold),
            blast_radius=int(cur.get("blast_radius", 1) if blast_radius is None else blast_radius),
            rapid_containment=bool(cur.get("rapid_containment", 0)
                                   if rapid_containment is None else rapid_containment),
            actor=actor,
            shadow_mode=(None if shadow_mode is None else bool(shadow_mode)),
            hourly_cap=(None if hourly_cap is None else int(hourly_cap)))
        if self.store is not None:
            self.store.append_audit(actor, "autonomy_policy_set", cls,
                                    f"level={p.get('level')} threshold={p.get('confidence_threshold')} "
                                    f"blast_radius={p.get('blast_radius')} "
                                    f"shadow_mode={p.get('shadow_mode')} cap={p.get('hourly_cap')}",
                                    detail=p)
        return p

    def promote_to_live(self, ttl_seconds: float = 3600.0, *,
                        asset_class: str | None = None, actor: str = "operator",
                        reason: str = "") -> dict:
        """Explicitly promote an asset-class policy out of shadow for a TTL."""
        cls = asset_class or self.asset_class or "default"
        if self.store is None:
            raise RuntimeError("no store configured for policy promotion")
        return self.store.promote_autonomy_policy(cls, ttl_seconds=ttl_seconds,
                                                  actor=actor, reason=reason)

    def enable_shadow_mode(self, *, asset_class: str | None = None, actor: str = "operator",
                           reason: str = "") -> dict:
        cls = asset_class or self.asset_class or "default"
        if self.store is None:
            raise RuntimeError("no store configured for shadow mode")
        return self.store.enable_shadow_mode(cls, actor=actor, reason=reason)

    def shadow_status(self, asset_class: str | None = None,
                      now: float | None = None) -> dict:
        """Effective shadow state for an asset class (accounts for TTL expiry)."""
        pol = self.policy_for(asset_class)
        now = float(now if now is not None else time.time())
        expires = float(pol.get("promotion_expires_at", 0.0) or 0.0)
        promoted = not bool(int(pol.get("shadow_mode", 1) or 0))
        expired = bool(promoted and expires and now >= expires)
        live = bool(promoted and not expired)
        return {"asset_class": pol.get("asset_class", asset_class or "default"),
                "level": pol.get("level", "observe_only"),
                "shadow_mode": not live, "promoted": promoted, "expired": expired,
                "live": live, "promoted_at": float(pol.get("promoted_at", 0.0) or 0.0),
                "promoted_by": str(pol.get("promoted_by", "") or ""),
                "promotion_expires_at": expires,
                "promotion_reason": str(pol.get("promotion_reason", "") or ""),
                "hourly_cap": int(pol.get("hourly_cap", 10) or 10), "now": now}

    def _recent_executions(self, asset_class: str, now: float) -> int:
        if self.store is None:
            return 0
        try:
            row = self.store.conn.execute(
                "SELECT COUNT(*) FROM response_actions WHERE created >= ? "
                "AND outcome IN ('executed','verified') AND COALESCE(shadow,0)=0 "
                "AND (asset_class=? OR (COALESCE(asset_class,'')='' AND ?='default'))",
                (now - 3600.0, asset_class, asset_class)).fetchone()
            return int(row[0] if row else 0)
        except Exception:
            return 0

    def decide(self, risk, *, confidence: float = 1.0, asset_class: str | None = None,
               target_count: int = 1, simulation: bool = False,
               pre_approved: bool = False, approved: bool = False,
               now: float | None = None) -> PolicyDecision:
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

        base = self._base_decision(risk, confidence=confidence, level=level, pol=pol,
                                   target_count=target_count, approved=approved)
        if base.decision != "allow" or action in OBSERVE_ONLY_ACTIONS:
            return base

        cls = str(pol.get("asset_class") or asset_class or "default")
        now = float(now if now is not None else time.time())
        cap = int(pol.get("hourly_cap", 10) or 10)
        if cap > 0:
            used = self._recent_executions(cls, now)
            if used >= cap and not approved:
                return PolicyDecision(
                    "needs_approval",
                    f"hourly execution cap reached for asset class '{cls}' ({used}/{cap} in the last hour)",
                    level, kill, shadow_mode=self._effective_shadow(pol, now))
        shadow = self._effective_shadow(pol, now)
        if shadow:
            st = self.shadow_status(pol.get("asset_class") or cls, now=now)
            reason = ("shadow mode active: state-changing action recorded as preview only; "
                      "explicit bounded promote-to-live required")
            if st.get("expired"):
                reason = ("live promotion expired: reverted to shadow mode; action recorded as "
                          "preview only")
            return PolicyDecision("shadow", reason, level, kill, shadow_mode=True)
        return PolicyDecision(base.decision, base.reason, level, kill, shadow_mode=False)

    def _effective_shadow(self, pol: dict, now: float) -> bool:
        if bool(int(pol.get("shadow_mode", 1) or 0)):
            return True
        expires = float(pol.get("promotion_expires_at", 0.0) or 0.0)
        if expires and now >= expires:
            return True
        return False

    def _base_decision(self, risk, *, confidence: float, level: str, pol: dict,
                       target_count: int, approved: bool) -> PolicyDecision:
        tier = str(getattr(risk, "level", DESTRUCTIVE))
        action = str(getattr(risk, "action", "") or "")
        if tier == CAUTION:
            if approved:
                return PolicyDecision("allow", "CAUTION action explicitly approved by operator",
                                      level, False)
            return PolicyDecision("needs_approval", "CAUTION action requires explicit operator approval",
                                  level, False)
        # SAFE
        threshold = float(pol.get("confidence_threshold", 0.8) or 0.8)
        blast = int(pol.get("blast_radius", 1) or 1)
        if confidence < threshold and not approved:
            return PolicyDecision("recommend",
                                  f"confidence {confidence:.2f} below threshold {threshold:.2f}: propose only",
                                  level)
        if int(target_count or 1) > blast and not approved:
            return PolicyDecision("needs_approval",
                                  f"blast radius {target_count} exceeds policy limit {blast}",
                                  level)
        if level == "observe_only":
            return PolicyDecision("recommend", "observe-only posture: response proposed, not executed",
                                  level)
        if level == "approve_each":
            if approved:
                return PolicyDecision("allow", "SAFE action approved by operator", level)
            if bool(pol.get("rapid_containment")) and confidence >= max(threshold, 0.9):
                return PolicyDecision("allow", "pre-approved rapid containment (SAFE) within policy",
                                      level)
            return PolicyDecision("needs_approval", "approve-each posture: SAFE action queued for approval",
                                  level)
        # autonomous_low_risk
        return PolicyDecision("allow", "autonomous-low-risk policy permits SAFE action", level)

    # -- kill switch ------------------------------------------------------
    def engage_kill_switch(self, actor: str = "operator", reason: str = "operator engaged") -> dict:
        return self.store.set_kill_switch(True, actor=actor, reason=reason)

    def release_kill_switch(self, actor: str = "operator", reason: str = "operator released") -> dict:
        return self.store.set_kill_switch(False, actor=actor, reason=reason)

    def kill_switch_engaged(self) -> bool:
        return bool(self.store.kill_switch_engaged()) if self.store is not None else False
