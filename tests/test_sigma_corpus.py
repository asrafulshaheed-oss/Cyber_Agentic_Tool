"""Sigma corpus ingestion tests: taxonomy preserved, framework folders skipped,
idempotent import, dry-run, enable semantics."""
from pathlib import Path

import pytest

from agentic_kali.detect.sigma_corpus import (corpus_stats, import_sigma_corpus)
from agentic_kali.store import Store

_RULE_WEB = """title: Agent UA Test Rule
id: 11111111-2222-3333-4444-555555555555
status: experimental
description: test corpus rule
author: ThreatDefence
level: medium
tags:
    - attack.reconnaissance
    - attack.t1594
    - atlas.aml.t0081
logsource:
    category: proxy
detection:
    selection:
        c-useragent|startswith: 'QwenCode/'
    condition: selection
"""

_RULE_PROC = """title: Process Test Rule
id: 66666666-7777-8888-9999-000000000000
level: high
tags:
    - attack.execution
    - attack.t1059.004
logsource:
    category: process_creation
detection:
    selection:
        action: shell_spawn
    condition: selection
"""


def _write(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


@pytest.fixture()
def corpus(tmp_path):
    root = tmp_path / "corpus"
    _write(root, "behaviors/sigma/web/agent_ua.yml", _RULE_WEB)
    _write(root, "general/sigma/process/proc.yml", _RULE_PROC)
    # duplicate rule id under another path
    _write(root, "general/sigma/process/dup.yml", _RULE_PROC)
    # per-framework, generated, retired and test dirs must be skipped
    _write(root, "frameworks/artex/sigma/x.yml",
           _RULE_PROC.replace("66666666", "aaaaaaaa"))
    _write(root, "feeds/by-framework/artex/x.yml",
           _RULE_PROC.replace("66666666", "bbbbbbbb"))
    _write(root, "generated/securityonion/sigma/general/x.yml",
           _RULE_PROC.replace("66666666", "cccccccc"))
    _write(root, "retired/old/x.yml", _RULE_PROC.replace("66666666", "dddddddd"))
    _write(root, "tests/fixtures/x.yml", _RULE_PROC.replace("66666666", "eeeeeeee"))
    # non-sigma yaml + invalid sigma
    _write(root, "general/README.yaml", "title: not a detection\nfoo: bar\n")
    _write(root, "general/sigma/broken.yml",
           "title: Missing detection body\nlogsource:\n  category: proxy\ndetection:\n")
    return root


def test_import_sigma_corpus_taxonomy_and_skip(tmp_path, corpus):
    st = Store(tmp_path / "corp.db")
    dry = import_sigma_corpus(st, corpus, dry_run=True)
    assert dry["files_imported"] == 2
    assert dry["files_scanned"] >= 3
    assert st.list_rules(limit=100) == [], "dry run must not persist"
    assert dry["by_bucket"] == {"behaviors": 1, "general": 1}

    res = import_sigma_corpus(st, corpus)
    assert res["files_imported"] == 2
    assert res["inserted"] == 2 and res["updated"] == 0 and res["unchanged"] == 0
    assert res["duplicates"] == 1
    assert res["skipped_non_sigma"] == 1
    assert res["skipped_invalid"] == 1
    assert res["atlas_rules"] == 1 and res["atlas_tags"] == ["atlas.aml.t0081"]
    assert "T1594" in res["techniques"] and "T1059.004" in res["techniques"]

    # Framework / generated / retired / test rules were never persisted.
    rules = st.list_rules(limit=100)
    assert len(rules) == 2
    ids = {r["id"] for r in rules}
    assert ids == {"11111111-2222-3333-4444-555555555555",
                   "66666666-7777-8888-9999-000000000000"}
    web = st.get_rule("11111111-2222-3333-4444-555555555555")
    assert web["source"] == "sigma-corpus"
    assert web["enabled"] == 0, "imported rules default to disabled"
    assert web["severity"] == "medium"
    assert "atlas.aml.t0081" in web["tags"]
    assert web["atlas"] == ["atlas.aml.t0081"]
    assert web["logsource"] == {"category": "proxy"}
    assert web["provenance"]["source_repo"] == "agentic-attack-detections"
    assert web["provenance"]["license"] == "MIT"
    assert web["provenance"]["upstream_path"] == "behaviors/sigma/web/agent_ua.yml"
    assert web["provenance"]["bucket"] == "behaviors"
    assert "T1594" in web["provenance"]["mitre_techniques"]

    stats = corpus_stats(st)
    assert stats["corpus_rules"] == 2
    assert stats["enabled"] == 0 and stats["disabled"] == 2
    assert stats["by_bucket"] == {"behaviors": 1, "general": 1}
    assert stats["atlas_rules"] == 1
    assert stats["atlas_tags"]["atlas.aml.t0081"] == 1
    assert stats["techniques_count"] >= 2
    assert stats["by_logsource"].get("proxy") == 1
    assert any(a["action"] == "sigma_corpus_imported"
               for a in st.list_audit_log(limit=20))


def test_import_sigma_corpus_idempotent_and_preserves_enable(tmp_path, corpus):
    st = Store(tmp_path / "corp2.db")
    first = import_sigma_corpus(st, corpus)
    assert first["inserted"] == 2
    # Operator enables one rule, then re-imports with default enable=False.
    st.set_rule_enabled("66666666-7777-8888-9999-000000000000", True)
    second = import_sigma_corpus(st, corpus)
    assert second["inserted"] == 0 and second["updated"] == 0
    # duplicate files still parsed, unique rules unchanged
    assert second["unchanged"] == 2
    assert st.get_rule("66666666-7777-8888-9999-000000000000")["enabled"] == 1
    assert st.get_rule("11111111-2222-3333-4444-555555555555")["enabled"] == 0
    # version stable across no-op re-import
    assert st.get_rule("66666666-7777-8888-9999-000000000000")["version"] == 1
    # explicit enable=True enables all and bumps version once
    third = import_sigma_corpus(st, corpus, enable=True)
    assert third["updated"] == 1 and third["inserted"] == 0
    assert third["unchanged"] == 1
    assert all(r["enabled"] == 1 for r in st.list_rules(limit=100))
    assert st.get_rule("11111111-2222-3333-4444-555555555555")["version"] == 2
    # corpus_stats filtered by source
    filtered = corpus_stats(st, source="other-source")
    assert filtered["corpus_rules"] == 0
    assert len(st.list_rules(limit=100)) == 2
    # audit chain remains valid
    assert st.verify_audit_chain()["ok"]


def test_import_sigma_corpus_missing_dir_and_bad_rule(tmp_path):
    st = Store(tmp_path / "corp3.db")
    with pytest.raises(FileNotFoundError):
        import_sigma_corpus(st, tmp_path / "does-not-exist")
    root = tmp_path / "c"
    _write(root, "x.yml", "title: broken\nlogsource:\n  category: x\ndetection:\n")
    res = import_sigma_corpus(st, root)
    assert res["skipped_invalid"] == 1 and res["files_imported"] == 0
