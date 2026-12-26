"""Portable tool GPG signature verification tests (optional publisher signing)."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.tool_manager import ToolManager

pytestmark = pytest.mark.skipif(not shutil.which("gpg"), reason="gpg not installed")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _make_signer(tmp_path):
    home = tmp_path / "gnupg"
    home.mkdir(mode=0o700)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home),
           "GNUPGHOME": str(home), "LANG": "C.UTF-8"}
    subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                    "--quick-generate-key", "Test Signer <t@example.com>", "ed25519",
                    "sign", "never"], check=True, capture_output=True, text=True, env=env)
    pub = subprocess.run(["gpg", "--batch", "--armor", "--export"], check=True,
                         capture_output=True, env=env).stdout
    fpr = ""
    cols = subprocess.run(["gpg", "--batch", "--with-colons", "--list-keys"], check=True,
                          capture_output=True, text=True, env=env).stdout
    for line in cols.splitlines():
        if line.startswith("fpr:"):
            fpr = line.split(":")[9]
            break
    return env, pub, fpr


def _sign(env, path: Path) -> bytes:
    out = path.with_suffix(path.suffix + ".asc")
    subprocess.run(["gpg", "--batch", "--yes", "--armor", "--detach-sign",
                    "-o", str(out), str(path)], check=True, capture_output=True, env=env)
    return out.read_bytes()


class _MapDownloader:
    def __init__(self, mapping: dict):
        self.mapping = mapping
        self.calls = []

    def __call__(self, url, dest, max_bytes, trusted_hosts):
        self.calls.append(url)
        data = self.mapping[url]
        Path(dest).write_bytes(data)
        return _sha(data), len(data), url


def _setup(tmp_path, env, pub, *, tamper_sig=False, fingerprint="", missing_key=False):
    tmp_path.mkdir(parents=True, exist_ok=True)
    archive = b"#!/bin/sh\necho signed-tool\n"
    bin_path = tmp_path / "release.bin"
    bin_path.write_bytes(archive)
    if tamper_sig:
        other = tmp_path / "other.bin"
        other.write_bytes(b"different content")
        sig = _sign(env, other)
    else:
        sig = _sign(env, bin_path)
    base = "https://github.com/acme/faketool/releases/download/v1.0.0/"
    entry = {
        "name": "faketool", "binary": "faketool", "version": "1.0.0",
        "source_url": base + "faketool.bin", "sha256": _sha(archive),
        "size": len(archive), "extract_mode": "binary", "bin_path": "faketool",
        "verify_cmd": [], "license": "MIT", "trust_tier": "official", "pinned": True,
        "signature_url": base + "faketool.bin.asc",
        "gpg_key_url": base + "pubkey.asc",
        "gpg_key_fingerprint": fingerprint,
    }
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"tools": [entry]}))
    mapping = {base + "faketool.bin": archive, base + "faketool.bin.asc": sig,
               base + "pubkey.asc": pub}
    tm = ToolManager(root=tmp_path / "tools", manifest_path=manifest,
                     local_override=tmp_path / "none.json",
                     downloader=_MapDownloader(mapping))
    return tm, base


def test_gpg_verified_install_records_signature_and_verify_checks_it(tmp_path):
    env, pub, fpr = _make_signer(tmp_path)
    tm, base = _setup(tmp_path, env, pub, fingerprint=fpr[-16:])
    res = tm.install("faketool", approved=True)
    assert res["status"] == "installed", res
    meta = json.loads((Path(res["path"]) / ".installed.json").read_text())
    assert meta["gpg_verified"] is True and meta["gpg_fingerprint"] == fpr
    v = tm.verify("faketool")
    assert v["ok"] is True and v["checks"]["gpg_signature"] is True


def test_gpg_bad_signature_and_wrong_fingerprint_fail_closed(tmp_path):
    env, pub, fpr = _make_signer(tmp_path)
    tm, _ = _setup(tmp_path, env, pub, tamper_sig=True)
    res = tm.install("faketool", approved=True)
    assert res["status"] == "rejected" and "gpg signature verification failed" in res["error"]
    assert not (tmp_path / "tools" / "faketool" / "1.0.0" / "faketool").exists()

    tm2, _ = _setup(tmp_path / "b", env, pub, fingerprint="0000000000000000")
    res2 = tm2.install("faketool", approved=True)
    assert res2["status"] == "rejected" and "fingerprint mismatch" in res2["error"]


def test_gpg_incomplete_configuration_rejected(tmp_path):
    env, pub, _ = _make_signer(tmp_path)
    tm, _ = _setup(tmp_path, env, pub)
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    manifest["tools"][0].pop("gpg_key_url")
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    tm2 = ToolManager(root=tmp_path / "tools2", manifest_path=tmp_path / "manifest.json",
                      local_override=tmp_path / "none.json",
                      downloader=tm.downloader)
    res = tm2.install("faketool", approved=True)
    assert res["status"] == "rejected" and "incomplete" in res["error"]
