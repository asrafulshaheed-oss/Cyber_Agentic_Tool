"""Portable tool manager: manifest pins, refusal, safe extraction, per-task PATH."""
import hashlib
import io
import json
import os
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from agentic_kali.tool_manager import (DEFAULT_MANIFEST, IntegrityError, PortableTool,
                                       ToolManager, load_manifest, manifest_hash, _check_url)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _zip_bytes(entries: dict[str, bytes], symlink: str = "") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        if symlink:
            zi = zipfile.ZipInfo(symlink)
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "/etc/passwd")
    return buf.getvalue()


def _tar_bytes(entries: dict[str, bytes], symlink: str = "") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))
        if symlink:
            ti = tarfile.TarInfo(symlink)
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
    return buf.getvalue()


def _manifest(tmp_path: Path, tools: list[dict], name: str = "manifest.json") -> Path:
    p = tmp_path / name
    p.write_text(json.dumps({"tools": tools}))
    return p


def _fake_tool(name="faketool", archive=b"", mode="binary", url=None, pinned=True,
               version="1.2.3", **kw) -> dict:
    url = url or f"https://github.com/acme/{name}/releases/download/v{version}/{name}.bin"
    d = {"name": name, "binary": name, "version": version, "description": "fixture tool",
         "capabilities": ["fixture"], "source_url": url,
         "sha256": _sha(archive) if pinned else "", "size": len(archive) if pinned else 0,
         "extract_mode": mode, "bin_path": kw.pop("bin_path", name),
         "verify_cmd": ["--version"], "license": "MIT", "trust_tier": "official",
         "repo": f"acme/{name}", "pinned": pinned}
    d.update(kw)
    return d


class _Downloader:
    def __init__(self, data: bytes, final_url: str | None = None,
                 lie_sha: str | None = None):
        self.data = data
        self.calls = []
        self.final_url = final_url
        self.lie_sha = lie_sha

    def __call__(self, url, dest, max_bytes, trusted_hosts):
        self.calls.append((url, max_bytes))
        Path(dest).write_bytes(self.data)
        return (self.lie_sha or _sha(self.data), len(self.data),
                self.final_url or url)


def test_repo_manifest_has_candidate_tools_and_is_unpinned_safe():
    tools = load_manifest(DEFAULT_MANIFEST)
    names = {t.name for t in tools}
    for want in ("nmap", "nuclei", "httpx", "katana", "ffuf", "dalfox", "sqlmap",
                 "subfinder", "amass", "feroxbuster", "nikto", "whatweb", "gobuster",
                 "dirsearch", "masscan", "tlsx", "gau", "waybackurls", "assetfinder",
                 "gowitness"):
        assert want in names, want
    assert len(manifest_hash(tools)) == 64
    # Nothing in the shipped manifest claims a fabricated pin.
    for t in tools:
        assert not (t.sha256 and len(t.sha256) == 64), f"{t.name} fabricated pin?"


def test_unpinned_refused_and_system_tool_preferred(tmp_path):
    mpath = _manifest(tmp_path, [_fake_tool("faketool", pinned=False),
                                 {"name": "sh", "binary": "sh", "version": "1",
                                  "source_url": "https://github.com/acme/sh/releases/x.bin",
                                  "sha256": "", "pinned": False}])
    tm = ToolManager(root=tmp_path / "tools", manifest_path=mpath, local_override=tmp_path / "none.json")
    res = tm.install("faketool", approved=True)   # even approved, unpinned is refused
    assert res["status"] == "unpinned" and res["pinned"] is False
    # Already installed system binary is preferred, no download attempted.
    called = []
    tm.downloader = lambda *a, **k: called.append(a) or (_ for _ in ()).throw(AssertionError("download"))
    res2 = tm.install("sh", approved=True)
    assert res2["status"] == "exists" and res2["scope"] == "system"
    assert not called
    # unknown tool
    assert tm.install("nope", approved=True)["status"] == "error"


def test_approval_gate_and_trusted_source_checks(tmp_path):
    arch = b"binary-content"
    mpath = _manifest(tmp_path, [
        _fake_tool("faketool", arch, mode="binary"),
        _fake_tool("httptool", arch, mode="binary", url="http://github.com/acme/x.bin"),
        _fake_tool("evilhost", arch, mode="binary", url="https://evil.example.com/x.bin"),
        _fake_tool("porttool", arch, mode="binary",
                   url="https://github.com:8443/acme/x.bin"),
    ])
    dl = _Downloader(arch)
    tm = ToolManager(root=tmp_path / "tools", manifest_path=mpath,
                     local_override=tmp_path / "none.json", downloader=dl)
    res = tm.install("faketool")   # no approval
    assert res["status"] == "needs-approval" and res["plan"]["sha256"] == _sha(arch)
    assert dl.calls == []
    assert tm.install("httptool", approved=True)["status"] == "error"
    assert tm.install("evilhost", approved=True)["status"] == "error"
    assert tm.install("porttool", approved=True)["status"] == "error"
    with pytest.raises(Exception):
        _check_url("https://user:pw@github.com/x.bin", {"github.com"})


def test_install_verify_remove_and_tamper_detection(tmp_path):
    arch = b"#!/bin/sh\necho fake 1.2.3\n"
    mpath = _manifest(tmp_path, [_fake_tool("faketool", arch, mode="binary")])
    dl = _Downloader(arch)
    tm = ToolManager(root=tmp_path / "tools", manifest_path=mpath,
                     local_override=tmp_path / "none.json", downloader=dl)
    # approval queue -> install
    plan = tm.install("faketool")
    assert plan["status"] == "needs-approval"
    res = tm.install("faketool", approved=True)
    assert res["status"] == "installed", res
    exe = Path(res["executable"])
    assert exe.is_file() and os.access(exe, os.X_OK)
    assert str(exe).startswith(str((tmp_path / "tools" / "faketool" / "1.2.3").resolve()))
    meta_files = list((tmp_path / "tools" / "faketool" / "1.2.3").glob(".installed.json"))
    assert meta_files
    v = tm.verify("faketool", runner=lambda argv: type("R", (), {
        "exit_code": 0, "stdout": "fake 1.2.3", "stderr": ""})())
    assert v["ok"] and v["checks"]["binary_sha256"] and v["checks"]["verify_cmd"]
    # second install without force -> exists
    assert tm.install("faketool", approved=True)["status"] == "exists"
    # tamper with the installed binary -> verify fails
    exe.write_bytes(b"#!/bin/sh\necho pwned\n")
    v2 = tm.verify("faketool")
    assert not v2["ok"] and any("sha256" in e for e in v2["errors"])
    # reinstall force replaces, remove cleans up
    res3 = tm.install("faketool", approved=True, force=True)
    assert res3["status"] == "installed"
    rm = tm.remove("faketool")
    assert rm["status"] == "removed" and not (tmp_path / "tools" / "faketool").exists()
    assert tm.remove("faketool")["status"] == "not-installed"


def test_checksum_mismatch_refuses_before_extract(tmp_path):
    arch = _zip_bytes({"faketool": b"good"})
    mpath = _manifest(tmp_path, [_fake_tool("faketool", arch, mode="zip")])
    bad = b"tampered-archive"
    dl = _Downloader(bad)
    tm = ToolManager(root=tmp_path / "tools", manifest_path=mpath,
                     local_override=tmp_path / "none.json", downloader=dl)
    res = tm.install("faketool", approved=True)
    assert res["status"] == "rejected" and "sha256 mismatch" in res["error"]
    tool_dir = tmp_path / "tools" / "faketool"
    assert not (tool_dir / "1.2.3").exists()
    assert not list(tool_dir.glob(".download-*")) if tool_dir.exists() else True
    # lying downloader: reports the expected digest/size but wrote different bytes
    good = _Downloader(arch, lie_sha=_sha(bad))
    tm2 = ToolManager(root=tmp_path / "tools2", manifest_path=mpath,
                      local_override=tmp_path / "none.json", downloader=good)
    res2 = tm2.install("faketool", approved=True)
    assert res2["status"] == "rejected"
    # size mismatch with valid digest
    t2 = _fake_tool("faketool", arch, mode="zip", size=len(arch) + 10)
    mpath2 = _manifest(tmp_path, [t2], name="m2.json")
    tm3 = ToolManager(root=tmp_path / "tools3", manifest_path=mpath2,
                      local_override=tmp_path / "none.json", downloader=_Downloader(arch))
    assert tm3.install("faketool", approved=True)["status"] == "rejected"


def test_zip_and_tar_safe_extraction(tmp_path):
    zb = _zip_bytes({"bin/faketool": b"zipbinary", "README": b"hi"})
    mpath = _manifest(tmp_path, [_fake_tool("faketool", zb, mode="zip", bin_path="bin/faketool")])
    tm = ToolManager(root=tmp_path / "tools", manifest_path=mpath,
                     local_override=tmp_path / "none.json", downloader=_Downloader(zb))
    res = tm.install("faketool", approved=True)
    assert res["status"] == "installed", res
    assert Path(res["executable"]).read_bytes() == b"zipbinary"
    assert tm.executable("faketool") == res["executable"]

    tb = _tar_bytes({"tartool": b"tarbinary"})
    mpath_t = _manifest(tmp_path, [_fake_tool("tartool", tb, mode="tar.gz")], name="mt.json")
    tm_t = ToolManager(root=tmp_path / "tools_t", manifest_path=mpath_t,
                       local_override=tmp_path / "none.json", downloader=_Downloader(tb))
    res_t = tm_t.install("tartool", approved=True)
    assert res_t["status"] == "installed" and Path(res_t["executable"]).read_bytes() == b"tarbinary"


def test_archive_traversal_and_symlink_rejected(tmp_path):
    # zip traversal
    evil_zip = _zip_bytes({"../escaped": b"x", "faketool": b"ok"})
    m1 = _manifest(tmp_path, [_fake_tool("faketool", evil_zip, mode="zip")], name="m1.json")
    tm1 = ToolManager(root=tmp_path / "t1", manifest_path=m1,
                      local_override=tmp_path / "none.json", downloader=_Downloader(evil_zip))
    r1 = tm1.install("faketool", approved=True)
    assert r1["status"] == "rejected" and "traversal" in r1["error"]
    assert not (tmp_path / "escaped").exists()
    # absolute path
    abs_zip = _zip_bytes({"/tmp/abs-evil": b"x", "faketool": b"ok"})
    m2 = _manifest(tmp_path, [_fake_tool("faketool", abs_zip, mode="zip")], name="m2.json")
    tm2 = ToolManager(root=tmp_path / "t2", manifest_path=m2,
                      local_override=tmp_path / "none.json", downloader=_Downloader(abs_zip))
    r2 = tm2.install("faketool", approved=True)
    assert r2["status"] == "rejected" and "absolute" in r2["error"]
    # zip symlink
    sym_zip = _zip_bytes({"faketool": b"ok"}, symlink="link")
    m3 = _manifest(tmp_path, [_fake_tool("faketool", sym_zip, mode="zip")], name="m3.json")
    tm3 = ToolManager(root=tmp_path / "t3", manifest_path=m3,
                      local_override=tmp_path / "none.json", downloader=_Downloader(sym_zip))
    r3 = tm3.install("faketool", approved=True)
    assert r3["status"] == "rejected" and "symlink" in r3["error"]
    # tar symlink
    sym_tar = _tar_bytes({"faketool": b"ok"}, symlink="link")
    m4 = _manifest(tmp_path, [_fake_tool("faketool", sym_tar, mode="tar.gz")], name="m4.json")
    tm4 = ToolManager(root=tmp_path / "t4", manifest_path=m4,
                      local_override=tmp_path / "none.json", downloader=_Downloader(sym_tar))
    r4 = tm4.install("faketool", approved=True)
    assert r4["status"] == "rejected" and "non-regular" in r4["error"]


def test_local_override_pins_entry_and_per_task_path(tmp_path):
    arch = b"#!bin"
    mpath = _manifest(tmp_path, [_fake_tool("faketool", pinned=False)])
    override = tmp_path / "override.json"
    override.write_text(json.dumps({"tools": [{
        "name": "faketool", "version": "9.9.9", "source_url":
        "https://github.com/acme/faketool/releases/download/v9.9.9/faketool.bin",
        "sha256": _sha(arch), "size": len(arch), "pinned": True}]}))
    dl = _Downloader(arch)
    tm = ToolManager(root=tmp_path / "tools", manifest_path=mpath,
                     local_override=override, downloader=dl)
    t = tm.get("faketool")
    assert t.version == "9.9.9" and t.sha256 == _sha(arch) and t.pinned
    found = tm.search("fixture")
    assert found and found[0]["installable"] is True and found[0]["installed"] is False
    res = tm.install("faketool", approved=True)
    assert res["status"] == "installed", res
    exe = Path(res["executable"])
    # per-task PATH maps the tool root according to the sandbox backend
    root = str((tmp_path / "tools").resolve())
    rel_bin = str(exe.parent)
    bwrap_path = tm.path_env(["faketool"], backend="bwrap")
    rlimit_path = tm.path_env(["faketool"], backend="rlimit")
    unshare_path = tm.path_env(["faketool"], backend="unshare")
    assert rel_bin in rlimit_path
    assert bwrap_path.startswith("/tmp/tools/")
    assert unshare_path.startswith("/opt/")
    assert tm.path_env(["other"], backend="bwrap").startswith("/usr/local/sbin")
    snap = tm.manifest_snapshot(["faketool"])
    assert len(snap["manifest_sha256"]) == 64 and snap["tools"][0]["pinned"] is True
    # manifest pin change invalidates verification
    override.write_text(json.dumps({"tools": [{
        "name": "faketool", "version": "9.9.9", "source_url":
        "https://github.com/acme/faketool/releases/download/v9.9.9/faketool.bin",
        "sha256": "0" * 64, "size": len(arch), "pinned": True}]}))
    tm.tools(refresh=True)
    v = tm.verify("faketool")
    assert not v["ok"] and any("manifest pin" in e for e in v["errors"])
