"""Fuzz target: requests to the status page.

The page has no login, so every request is hostile input. Whatever the request target and Host header are,
route() must answer with one of its known status codes instead of raising, must only ever offer the report or SBOM
of the recorded run for download, and must never reflect markup from the request into a page.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import atheris

with atheris.instrument_imports(include=["vulnscan"]):
    from vulnscan import status

OUT = Path(tempfile.mkdtemp(prefix="fuzz-status-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None))
RUN_ID = "20260101-000000"
FINDING = {"repo": "r1", "path": "bin/libssl.dll", "component": "openssl", "version": "1.1.1k",
           "vuln_id": "CVE-2021-3711", "severity": "CRITICAL", "priority": "P2", "cvss_score": 9.8, "kev": None}
EVIDENCE = OUT / status.RESULTS_DIR / f"{RUN_ID}_r1"
EVIDENCE.mkdir(parents=True)
status.write_result(
    EVIDENCE, run_id=RUN_ID, exit_code=0, coverage=[{"repo": "r1", "engines": {}}],
    summary={"status_ok": True, "problems": [], "total": 1, "p1": 0, "kev": 0, "eol": 0, "sev": {"CRITICAL": 1},
             "per_repo": [{"name": "r1", "revision": "r42", "files": 1, "sev": {"CRITICAL": 1}, "ok": True}]},
    meta={"run_id": RUN_ID, "repos": [{"name": "r1"}]}, findings=[FINDING], upgrades=[],
    report=f"vulnscan_r1_{RUN_ID}.xlsx", sboms=[])
CTX = status.Context(status.Store(OUT), frozenset({"status.example.com"}), status.Live())
DOWNLOADS = {f"vulnscan_r1_{RUN_ID}.xlsx", f"vulnscan_r1_{RUN_ID}.cdx.json"}
STATUSES = {200, 400, 404, 405, 414, 421}


def TestOneInput(data: bytes) -> None:
    # first byte: method and whether the Host header is fuzzed too; then "target\nhost"
    if not data:
        return
    method = ("GET", "HEAD", "POST", "GET")[data[0] & 3]
    target, _, host = data[1:].decode("utf-8", "replace").partition("\n")
    resp = status.route(method, target, host if data[0] & 4 else "127.0.0.1:8642", CTX)
    assert resp.status in STATUSES, (resp.status, target)
    assert not resp.download or resp.download in DOWNLOADS, (resp.download, target)
    if resp.ctype.startswith("text/html"):
        assert b"<script" not in resp.body.lower() and b"<img" not in resp.body.lower(), target


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
