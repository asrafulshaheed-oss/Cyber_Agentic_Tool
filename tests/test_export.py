"""Rule export pipeline tests: Sigma / YARA / Suricata compilation + validation."""
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.detect.export import (export_rules, export_sigma, export_suricata,
                                        export_yara, _safe_ident, _suricata_escape)
from agentic_kali.detect.sigma import SigmaRule
from agentic_kali.store import Store

OPERATOR_RULE = """title: Suspicious Web Path Probe
id: test-export-web-probe
status: stable
description: Detects probing for credential files via HTTP.
level: medium
logsource:
  category: webserver
detection:
  selection:
    cs-uri-stem|contains:
      - /.claude/.credentials.json
      - /.mcp.json
    cs-method: GET
  condition: selection
tags:
  - attack.reconnaissance
  - attack.t1595.003
"""

DNS_RULE = """title: Callback Domain Query
id: test-export-dns-cb
level: high
logsource:
  category: dns_query
detection:
  selection:
    query|endswith: '.callback.example'
  condition: selection
tags:
  - attack.t1071.004
"""


@pytest.fixture()
def store(tmp_path):
    st = Store(tmp_path / "export.db")
    st.upsert_rule({"id": "test-export-web-probe", "source": "operator",
                    "rule_text": OPERATOR_RULE, "language": "sigma", "enabled": 1,
                    "mitre_technique": "T1595.003", "severity": "medium",
                    "title": "Suspicious Web Path Probe"})
    st.upsert_rule({"id": "test-export-dns-cb", "source": "operator",
                    "rule_text": DNS_RULE, "language": "sigma", "enabled": 1,
                    "mitre_technique": "T1071.004", "severity": "high",
                    "title": "Callback Domain Query"})
    yield st
    st.close()


def test_sigma_export_validates_and_includes_behaviors(store):
    res = export_sigma(store)
    assert res["format"] == "sigma" and res["validation"]["errors"] == 0
    ids = {r["id"] for r in res["rules"]}
    assert "test-export-web-probe" in ids
    assert "beh-agent-web-config-probe" in ids
    for item in res["rules"]:
        assert item["text"].startswith("# exported") or item["text"].startswith("# Native")
        parsed = SigmaRule.from_yaml(item["text"])
        assert parsed.title
    beh = next(r for r in res["rules"] if r["id"] == "beh-agent-ai-hulud-dns")
    assert "atlas.aml." in beh["text"] or "attack.t1071.001" in beh["text"]


def test_yara_export_has_strings_and_meta(store):
    res = export_yara(store)
    assert res["format"] == "yara" and res["count"] > 0
    web = next(r for r in res["rules"] if r["id"] == "test-export-web-probe")
    txt = web["text"]
    assert txt.startswith("rule ") and "condition:" in txt
    assert '"title = \\"Suspicious Web Path Probe\\""' in txt or 'title = "Suspicious Web Path Probe"' in txt
    assert '/.claude/.credentials.json' in txt
    assert 'technique = "T1595.003"' in txt
    assert "any of them" in txt
    # behaviour rules with indicators are present
    beh_ids = {r["id"] for r in res["rules"] if r["source"] == "behaviors"}
    assert "beh-agent-web-config-probe" in beh_ids
    assert "beh-agent-ai-hulud-dns" in beh_ids
    # non-indicator behavior rule skipped honestly
    assert "beh-agent-cloud-azure-openai-keys" not in beh_ids
    # identifier safety: balanced braces, unique rule names
    names = [re.match(r"rule (\w+)", r["text"]).group(1) for r in res["rules"]]
    assert len(names) == len(set(names))
    for r in res["rules"]:
        assert r["text"].count("{") == r["text"].count("}")


def test_suricata_export_network_rules(store):
    res = export_suricata(store)
    assert res["format"] == "suricata"
    assert res["validation"]["format_ok"] is True
    assert res["count"] >= 6
    assert len(res["rules"]) == res["validation"]["distinct_sids"]
    joined = "\n".join(res["rules"])
    assert "http.uri" in joined and "/.claude/.credentials.json" in joined
    assert "dns.query" in joined and ".callback.example" in joined
    assert "http.user_agent" in joined and "Claude-User (claude-code/" in joined
    assert "http.host" in joined and "api.deepseek.com" in joined
    # no unescaped double-quote inside content payloads; sid bounds
    for line in res["rules"]:
        assert line.startswith(("alert http any any -> any any", "alert dns any any -> any any"))
        assert line.endswith(")")
        sid = int(re.search(r"sid:(\d+);", line).group(1))
        assert 1_000_000 <= sid <= 9_000_000
        assert "metadata:" in line and "mitre" in line


def test_export_deterministic(store):
    a = export_suricata(store)
    b = export_suricata(store)
    assert a["rules"] == b["rules"]
    ya = export_yara(store)
    yb = export_yara(store)
    assert [r["text"] for r in ya["rules"]] == [r["text"] for r in yb["rules"]]


def test_export_write_files(store, tmp_path):
    out = tmp_path / "sigma"
    res = export_rules(store, "sigma", out_dir=out)
    assert out.is_dir() and (out / "manifest.json").is_file()
    assert len(res["written"]) == res["count"] + 1
    first = next(r for r in res["rules"] if r["id"] == "test-export-web-probe")
    assert (out / first["filename"]).read_text() == first["text"]

    out_y = tmp_path / "yara"
    res_y = export_rules(store, "yara", out_dir=out_y)
    combined = (out_y / "all_yara_rules.yar").read_text()
    assert combined.count("rule ") == res_y["count"]

    out_s = tmp_path / "suricata"
    res_s = export_rules(store, "suricata", out_dir=out_s)
    lines = (out_s / "cyber_rules.rules").read_text().splitlines()
    assert len(lines) == res_s["count"]


def test_export_rejects_unknown_format_and_sanitizes(store):
    with pytest.raises(ValueError):
        export_rules(store, "nope")
    assert _safe_ident("123 bad-id!")[0].isalpha()
    assert _suricata_escape('a"b;c\nd') == 'a\\"b\\;c d'
    # enabled/source filters
    res = export_sigma(store, include_behavior=False, sources=["operator"])
    assert {r["id"] for r in res["rules"]} == {"test-export-web-probe", "test-export-dns-cb"}
    res_beh = export_sigma(store, sources=["behavior"])
    assert all(r["id"].startswith("beh-") for r in res_beh["rules"])
