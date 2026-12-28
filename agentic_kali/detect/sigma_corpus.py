"""Sigma corpus ingestion (clean-room import of external Sigma rule packs).

Reads Sigma YAML files from an untrusted/third-party directory, validates them
through our own Sigma parser, and stores them in SQLite preserving the full
taxonomy: tags, ATLAS tags, logsource, ATT&CK techniques and provenance
(upstream path, license, source repo).

Design rules:
* Per-framework folders are skipped by default (``frameworks/`` and
  ``feeds/by-framework/``), as are generated conversion mirrors
  (``generated/``) that duplicate canonical rules, hidden directories and
  test fixtures.  Callers can override with ``skip_dirs``.
* Import is idempotent: unchanged rules are not rewritten (version stable) and
  an operator's enabled/disabled choice is preserved unless ``enable=True``.
* Default ``enable=False``: imported rules are stored disabled until reviewed.
* Every write goes through ``Store.upsert_rule`` so provenance columns are
  persisted and the audit ledger records the import.
"""
from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path

from .sigma import SigmaRule, parse_sigma_yaml

DEFAULT_SKIP_DIRS = ("frameworks", "by-framework", "generated", "retired", "tests",
                     ".git", "__pycache__", "node_modules")
_SIGMA_EXTS = (".yml", ".yaml")
UPSTREAM_REPO = "agentic-attack-detections"
UPSTREAM_LICENSE = "MIT"
CORPUS_SOURCE_DEFAULT = "sigma-corpus"


def _iter_sigma_files(root: Path, skip_dirs: tuple[str, ...]):
    skipped = 0
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_parts = Path(dirpath).relative_to(root).parts
        keep = []
        for d in sorted(dirnames):
            if d.startswith(".") or d in skip_dirs:
                skipped += 1
                continue
            keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            if not fn.lower().endswith(_SIGMA_EXTS):
                continue
            # Never treat a file under a skipped path as a rule (walk already
            # prunes, this is belt-and-braces).
            if any(p in skip_dirs for p in rel_parts):
                continue
            files.append(Path(dirpath) / fn)
    return files, skipped


def _atlas_tags(tags: list[str]) -> list[str]:
    out = []
    for t in tags:
        s = str(t).strip()
        if s.lower().startswith("atlas.") and s not in out:
            out.append(s)
    return out


def _rule_bucket(rel_path: str) -> str:
    parts = Path(rel_path).parts
    if parts:
        if len(parts) >= 2 and parts[0] in ("behaviors", "general"):
            return parts[0]
        return parts[0]
    return "root"


def import_sigma_corpus(store, directory: str | Path, *, source: str = CORPUS_SOURCE_DEFAULT,
                        enable: bool = False, dry_run: bool = False,
                        skip_dirs: tuple[str, ...] | list[str] | None = None,
                        actor: str = "operator", limit: int = 0) -> dict:
    """Import Sigma rules from ``directory`` into the detection rule store.

    Returns a statistics dict.  ``dry_run=True`` parses and validates without
    persisting anything.
    """
    root = Path(directory).expanduser()
    if not root.is_dir():
        raise FileNotFoundError(f"sigma corpus directory not found: {directory}")
    root = root.resolve()
    skip = tuple(DEFAULT_SKIP_DIRS if skip_dirs is None else skip_dirs)
    files, skipped_dirs = _iter_sigma_files(root, skip)
    if limit and int(limit) > 0:
        files = files[:int(limit)]
    stats = {
        "ok": True, "directory": str(root), "dry_run": bool(dry_run), "enable": bool(enable),
        "source": source, "files_scanned": len(files), "files_imported": 0,
        "skipped_dirs": skipped_dirs, "skipped_non_sigma": 0, "skipped_invalid": 0,
        "duplicates": 0, "inserted": 0, "updated": 0, "unchanged": 0,
        "errors": [], "by_bucket": {}, "techniques": [], "atlas_rules": 0,
        "atlas_tags": [], "severities": {}, "logsources": {}, "rule_ids": [],
    }
    seen_ids: set[str] = set()
    parsed_rows: list[dict] = []
    for path in files:
        rel = str(path.relative_to(root).as_posix())
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception as exc:  # pragma: no cover - unreadable file
            stats["skipped_invalid"] += 1
            stats["errors"].append({"path": rel, "error": f"read: {exc}"[:200]})
            continue
        if "detection:" not in text or "logsource:" not in text:
            stats["skipped_non_sigma"] += 1
            continue
        try:
            raw = parse_sigma_yaml(text)
            if not isinstance(raw, dict) or not raw.get("title") or not raw.get("detection"):
                raise ValueError("missing title or detection")
            rule = SigmaRule.from_dict(raw, rule_text=text, source=source)
        except Exception as exc:
            stats["skipped_invalid"] += 1
            if len(stats["errors"]) < 25:
                stats["errors"].append({"path": rel, "error": f"parse: {exc}"[:200]})
            continue
        rid = str(rule.id or "")
        if not rid:
            rid = "sigma-" + hashlib.sha1((str(rule.title) + text).encode()).hexdigest()[:10]
        if rid in seen_ids:
            stats["duplicates"] += 1
            continue
        seen_ids.add(rid)
        tags = list(rule.tags)
        atlas = _atlas_tags(tags)
        logsource = dict(rule.logsource or {})
        bucket = _rule_bucket(rel)
        prov = {
            "source_repo": UPSTREAM_REPO, "license": UPSTREAM_LICENSE,
            "upstream_path": rel, "bucket": bucket,
            "sha1": hashlib.sha1(text.encode("utf-8", errors="replace")).hexdigest(),
            "corpus_source": source, "mitre_techniques": list(rule.mitre_techniques),
        }
        parsed_rows.append({
            "id": rid, "title": rule.title, "rule_text": text, "source": source,
            "severity": rule.severity, "technique": rule.technique,
            "mitre_techniques": list(rule.mitre_techniques), "tags": tags,
            "atlas": atlas, "logsource": logsource, "provenance": prov,
            "bucket": bucket, "description": rule.description,
        })
        stats["by_bucket"][bucket] = stats["by_bucket"].get(bucket, 0) + 1
        stats["severities"][rule.severity] = stats["severities"].get(rule.severity, 0) + 1
        ls_cat = str(logsource.get("category") or logsource.get("service") or
                     logsource.get("product") or "other")
        stats["logsources"][ls_cat] = stats["logsources"].get(ls_cat, 0) + 1
        for t in rule.mitre_techniques:
            if t and t not in stats["techniques"]:
                stats["techniques"].append(t)
        if atlas:
            stats["atlas_rules"] += 1
            for a in atlas:
                if a not in stats["atlas_tags"]:
                    stats["atlas_tags"].append(a)
        stats["rule_ids"].append(rid)

    stats["files_imported"] = len(parsed_rows)
    if dry_run:
        return stats

    for row in parsed_rows:
        existing = store.get_rule(row["id"])
        desired_enabled = True if enable else (bool(existing.get("enabled")) if existing else False)
        if existing and existing.get("rule_text") == row["rule_text"] and \
                existing.get("source") == row["source"] and \
                (existing.get("provenance") or {}).get("upstream_path") == \
                row["provenance"]["upstream_path"] and \
                bool(int(existing.get("enabled") or 0)) == desired_enabled:
            stats["unchanged"] += 1
            continue
        store.upsert_rule({
            "id": row["id"], "source": row["source"], "rule_text": row["rule_text"],
            "language": "sigma", "enabled": desired_enabled,
            "mitre_technique": row["technique"], "severity": row["severity"],
            "description": row["description"], "title": row["title"],
            "auto_generated": False, "tags": row["tags"], "atlas": row["atlas"],
            "logsource": row["logsource"], "provenance": row["provenance"],
        })
        if existing:
            stats["updated"] += 1
        else:
            stats["inserted"] += 1

    summary = {k: stats[k] for k in ("files_scanned", "files_imported", "inserted",
                                     "updated", "unchanged", "skipped_invalid",
                                     "skipped_non_sigma", "duplicates", "atlas_rules")}
    try:
        store.append_audit(actor, "sigma_corpus_imported",
                           str(root),
                           f"imported {stats['files_imported']} Sigma rule(s) from {source} "
                           f"(+{stats['inserted']} new, {stats['updated']} updated)",
                           detail=summary)
    except Exception:
        pass
    return stats


def corpus_stats(store, *, source: str = "") -> dict:
    """Summarize imported Sigma corpus rules present in the store."""
    rows = store.list_rules(limit=100000)
    out = {
        "total_rules": len(rows), "corpus_rules": 0, "enabled": 0, "disabled": 0,
        "by_bucket": {}, "by_source": {}, "by_severity": {}, "by_logsource": {},
        "atlas_rules": 0, "atlas_tags": {}, "techniques": [],
    }
    techs = set()
    atlas_counts: dict[str, int] = {}
    for r in rows:
        prov = r.get("provenance") or {}
        is_corpus = bool(prov.get("source_repo") == UPSTREAM_REPO or
                         str(r.get("source") or "").startswith(CORPUS_SOURCE_DEFAULT))
        if source and str(r.get("source") or "") != source:
            is_corpus = False
        if source:
            is_corpus = str(r.get("source") or "") == source
        src = str(r.get("source") or "unknown")
        out["by_source"][src] = out["by_source"].get(src, 0) + 1
        if not is_corpus:
            continue
        out["corpus_rules"] += 1
        if r.get("enabled"):
            out["enabled"] += 1
        else:
            out["disabled"] += 1
        bucket = str(prov.get("bucket") or "unknown")
        out["by_bucket"][bucket] = out["by_bucket"].get(bucket, 0) + 1
        sev = str(r.get("severity") or "unknown")
        out["by_severity"][sev] = out["by_severity"].get(sev, 0) + 1
        ls = r.get("logsource") or {}
        cat = str(ls.get("category") or ls.get("service") or ls.get("product") or "other")
        out["by_logsource"][cat] = out["by_logsource"].get(cat, 0) + 1
        atlas = list(r.get("atlas") or [])
        if atlas:
            out["atlas_rules"] += 1
        for a in atlas:
            atlas_counts[a] = atlas_counts.get(a, 0) + 1
        t = str(r.get("mitre_technique") or "")
        if t:
            techs.add(t)
        for t2 in (prov.get("mitre_techniques") or []):
            if t2:
                techs.add(str(t2))
    out["techniques"] = sorted(techs)
    out["techniques_count"] = len(techs)
    out["atlas_tags"] = dict(sorted(atlas_counts.items(), key=lambda kv: (-kv[1], kv[0])))
    return out
