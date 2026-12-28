#!/usr/bin/env python3
"""Regenerate docs/DEFENSE_COVERAGE.md from the real purple-team harness.

For every MITRE technique that currently has a detection rule, this runs the
safe synthetic purple-team simulation against an in-scope lab asset, records
the resulting evidence, and then writes the coverage document.  The document is
never hand-edited: a technique is only counted as ``covered`` when the harness
itself recorded a detection alert.

Usage: python3 scripts/generate_defense_coverage.py [--out docs/DEFENSE_COVERAGE.md]
"""
from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.detect import DetectionEngine, ScopeResolver
from agentic_kali.detect.mitre import normalize_technique
from agentic_kali.egress_guard import EgressGuard, NoiseGovernor
from agentic_kali.respond.purple import (coverage_matrix, defense_coverage_markdown,
                                         simulate_attack)
from agentic_kali.security import Scope, ScopeManager
from agentic_kali.store import Store

LAB_ASSET = "10.0.0.5"


class _Ctx:
    def __init__(self, store, sm):
        self.store = store
        self.scope_manager = sm
        self.egress = EgressGuard(sm)
        self.governor = NoiseGovernor(rate_per_sec=50.0)
        self.settings = None
        self.router = None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "docs" / "DEFENSE_COVERAGE.md"))
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="coverage-") as tmp:
        st = Store(Path(tmp) / "coverage.db")
        try:
            sm = ScopeManager(Scope(allowed_ips=["10.0.0.0/24"], allow_localhost=True))
            ctx = _Ctx(st, sm)
            scope = ScopeResolver(ctx=ctx, store=st)
            eng = DetectionEngine(st, ctx=ctx, scope=scope)
            rules = eng.list_rules(enabled=True)
            techniques: list[str] = []
            for r in rules:
                t = normalize_technique(r.get("technique") or "")
                if t and t not in techniques:
                    techniques.append(t)
            for t in techniques:
                simulate_attack(st, eng, technique=t, asset=LAB_ASSET)
            # Rule-matrix gaps are captured BEFORE the behaviour axis runs, so a
            # behaviour rule's ATT&CK tag never looks like a missing Sigma rule.
            cov = coverage_matrix(st, eng)
            s = cov["summary"]
            # Behaviour-axis rules (AAD-adapted, MIT) also go through the real
            # purple simulator so the doc shows what was actually exercised.
            from agentic_kali.detect.behaviors import BEHAVIOR_RULES
            for br in BEHAVIOR_RULES:
                try:
                    simulate_attack(st, eng, technique=br.id, asset=LAB_ASSET)
                except Exception:
                    pass
            md = defense_coverage_markdown(st, eng)
            Path(args.out).write_text(md)
            print(f"wrote {args.out}: rules={s['with_rules']} tested={s['tested_techniques']} "
                  f"detected={s['detected_techniques']} gaps={s['gaps']}")
            return 0
        finally:
            st.close()


if __name__ == "__main__":
    raise SystemExit(main())
