"""Status page: result files, request routing, live state, downloads and the server."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

import pytest
from test_report_notify_cli import COVERAGE, EOL, FINDINGS, META, _finding

from vulnscan import cli, enrich, scanners, status, svn, upgrade, util
from vulnscan.statuspage import COMPLETE, FAILED, INCOMPLETE, INTERRUPTED, RUNNING, UNREADABLE

RUN_ID = "20260101-000000"
KEY = f"{RUN_ID}_r1"
HOST = "127.0.0.1:8642"
CLEAN = [{"repo": "r1", "url": "https://svn.example.com/r1", "revision": "42", "files": 10,
          "engines": {"grype (packages)": {"status": "ok", "duration": "0:01"}}}]


def _record(out: Path, run_id: str = RUN_ID, coverage=COVERAGE, findings=FINDINGS, report: bool = True) -> Path:
    """A finished run in the output folder, written the way cli._run writes it."""
    findings = [dict(f) for f in findings]
    upgrades = upgrade.plan(findings, EOL)
    summary = cli.summarize(findings, coverage, EOL, ["r1"], upgrades=upgrades)
    evidence = out / status.RESULTS_DIR / f"{run_id}_r1"
    evidence.mkdir(parents=True)
    name = f"vulnscan_r1_{run_id}.xlsx"
    status.write_result(evidence, run_id=run_id, exit_code=0 if summary["status_ok"] else 3, summary=summary,
                        meta={**META, "run_id": run_id}, coverage=coverage, findings=findings, upgrades=upgrades,
                        report=name, sboms=[])
    if report:
        (out / name).write_bytes(b"PK report " + run_id.encode())
    return evidence


def _edit(evidence: Path, change, name: str = status.RESULT) -> None:
    doc = json.loads((evidence / name).read_text())
    change(doc)
    (evidence / name).write_text(json.dumps(doc))


def _ctx(out: Path, hosts=()) -> status.Context:
    return status.Context(status.Store(out), frozenset(hosts), status.Live())


def _get(ctx, target: str, host: str = HOST, method: str = "GET") -> status.Response:
    return status.route(method, target, host, ctx)


def _page(ctx, target: str) -> str:
    resp = _get(ctx, target)
    assert resp.status == 200 and resp.ctype.startswith("text/html")
    return resp.body.decode()


# --- result files ------------------------------------------------------------
def test_result_round_trip_keeps_every_finding(tmp_path):
    _record(tmp_path)
    store = status.Store(tmp_path)
    run, = store.runs()
    assert run["status"] == INCOMPLETE and run["view"]["total"] == len(FINDINGS)  # COVERAGE has a failed engine
    rows = store.findings(run)
    assert len(rows) == len(FINDINGS)
    assert rows[0]["priority"] == "P1" and rows[0]["kev"]  # the order of the Findings sheet: KEV first
    assert not list((tmp_path / status.RESULTS_DIR / KEY).glob("*.tmp"))


def test_clean_run_reads_complete(tmp_path):
    _record(tmp_path, coverage=CLEAN)
    run, = status.Store(tmp_path).runs()
    assert run["status"] == COMPLETE
    html = _page(_ctx(tmp_path), "/")
    assert "Scan complete" in html and "NOT an all-clear" not in html


def test_incomplete_run_lists_its_problems_and_never_reads_as_complete(tmp_path):
    _record(tmp_path)
    html = _page(_ctx(tmp_path), "/")
    assert "SCAN INCOMPLETE - this is NOT an all-clear" in html and "osv-scanner failed" in html
    assert "Scan complete" not in html
    assert "lib/implib/" in html and "x.zip" in html  # excluded path and coverage gap


def _truncate(evidence: Path) -> None:
    data = (evidence / status.RESULT).read_bytes()
    (evidence / status.RESULT).write_bytes(data[:len(data) // 2])


@pytest.mark.parametrize("damage", [
    _truncate,
    lambda e: (e / status.RESULT).write_text("[]"),
    lambda e: (e / status.RESULT).write_bytes(b"\xff\xfe not json"),
    lambda e: _edit(e, lambda d: d.update(schema=2)),
    lambda e: _edit(e, lambda d: d.update(run_id="20250101-000000")),
    lambda e: _edit(e, lambda d: d.update(status="clean")),
    lambda e: _edit(e, lambda d: d.update(status="complete")),  # contradicts the recorded problems
    lambda e: _edit(e, lambda d: d["summary"].pop("total")),
    lambda e: _edit(e, lambda d: d["summary"].update(per_repo="none")),
    lambda e: _edit(e, lambda d: d.update(coverage=[{"repo": "r1", "excluded": [["only-a-path"]]}])),
])
def test_damaged_result_is_unreadable_never_complete(tmp_path, damage):
    damage(_record(tmp_path))
    run, = status.Store(tmp_path).runs()
    assert run["status"] == UNREADABLE and run["why"]
    html = _page(_ctx(tmp_path), "/")
    assert "cannot be read" in html and "not an all-clear" in html and "Scan complete" not in html
    assert json.loads(_get(_ctx(tmp_path), "/status.json").body)["last_run"]["status"] == UNREADABLE


def test_run_without_a_result_file_is_not_an_all_clear(tmp_path):
    (tmp_path / status.RESULTS_DIR / KEY).mkdir(parents=True)  # killed mid-scan: only the folder exists
    run, = status.Store(tmp_path).runs()
    assert run["status"] == INTERRUPTED
    assert "No result was recorded for this run" in _page(_ctx(tmp_path), "/")
    assert "this run recorded no results" in _page(_ctx(tmp_path), "/findings")


def test_failed_run_is_shown_and_an_older_result_is_only_linked(tmp_path):
    _record(tmp_path, coverage=CLEAN)
    newer = "20260102-000000"
    status.write_failed(tmp_path / status.RESULTS_DIR / f"{newer}_r1", run_id=newer, error="svn: <E170013> down",
                        meta={"run_id": newer, "repos": ["r1"], "started": "2026-01-02 00:00 UTC"})
    runs = status.Store(tmp_path).runs()
    assert [r["status"] for r in runs] == [FAILED, COMPLETE]
    html = _page(_ctx(tmp_path), "/")
    assert "SCAN FAILED - no results" in html and "svn: &lt;E170013&gt; down" in html
    assert "Latest run with results" in html and f"runs/{KEY}" in html
    assert "Scan complete" not in html and "KNOWN EXPLOITED" not in html  # the older numbers are not shown as current


def test_result_folder_that_cannot_be_listed_is_an_error_not_no_scan_yet(tmp_path, monkeypatch):
    _record(tmp_path)

    def denied(path):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(status.os, "listdir", denied)
    with pytest.raises(PermissionError):
        _get(_ctx(tmp_path), "/")


def test_no_scan_yet(tmp_path):
    ctx = _ctx(tmp_path)
    assert "No scan has finished yet" in _page(ctx, "/")
    assert "No scan has finished yet" in _page(ctx, "/findings")
    assert "No scan has run yet" in _page(ctx, "/runs")
    assert json.loads(_get(ctx, "/status.json").body)["last_run"] is None


# --- findings ----------------------------------------------------------------
def test_findings_page_escapes_untrusted_text(tmp_path):
    _record(tmp_path)
    html = _page(_ctx(tmp_path), "/findings")
    assert "<script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "=cmd|&#x27;/C calc&#x27;!A0" in html and "web/@evil.js" in html
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2025-0411"' in html
    assert "SCAN INCOMPLETE" in html  # the table of an incomplete scan says so


def test_findings_filters(tmp_path):
    _record(tmp_path)
    ctx = _ctx(tmp_path)
    assert "Showing 1–4 of 4 matching findings (4 in total)" in _page(ctx, "/findings")
    assert "Showing 1–1 of 1 matching" in _page(ctx, "/findings?severity=HIGH")
    assert "Showing 1–2 of 2 matching" in _page(ctx, "/findings?priority=P2")
    assert "Showing 1–1 of 1 matching" in _page(ctx, "/findings?kev=1")
    assert "Showing 1–1 of 1 matching" in _page(ctx, "/findings?q=7-ZIP")
    assert "Showing 1–2 of 2 matching" in _page(ctx, "/findings?q=cve-2021-3711&repo=r1")
    assert "No findings match the filter" in _page(ctx, "/findings?q=nothing-like-this")
    # values that are not offered are ignored, never reflected into the page
    html = _page(ctx, "/findings?severity=%3Cb%3E&repo=nope&priority=P9&kev=yes")
    assert "Showing 1–4 of 4 matching" in html and "<b>" not in html.split("<form")[1].split("</form>")[0]
    assert _page(ctx, f"/runs/{KEY}/findings?kev=1").count("<tr>") == 2  # header + one finding


def test_findings_pagination_clamps_bad_page_numbers(tmp_path):
    many = [_finding(path=f"bin/lib{i:03}.dll") for i in range(250)]
    _record(tmp_path, findings=many, coverage=CLEAN)
    ctx = _ctx(tmp_path)
    first = _page(ctx, "/findings")
    assert "Showing 1–100 of 250 matching" in first and "page 1 of 3" in first and "page=2" in first
    assert "Showing 201–250 of 250 matching" in _page(ctx, "/findings?page=3")
    assert "Showing 101–200 of 100 matching" not in _page(ctx, "/findings?page=2&q=lib0")  # 100 match: one page
    for bad in ("999999", "0", "-1", "abc", "%D9%A1%D9%A2", "1e3", "9" * 40):
        html = _page(ctx, f"/findings?page={bad}")
        assert "Showing 1–100 of 250" in html or "Showing 201–250 of 250" in html, bad
    assert "page=2" in _page(ctx, "/findings?severity=CRITICAL&q=lib") and "severity=CRITICAL" in _page(
        ctx, "/findings?severity=CRITICAL&q=lib")


@pytest.mark.parametrize("damage", [
    lambda e: (e / status.FINDINGS).unlink(),
    lambda e: (e / status.FINDINGS).write_text("{"),
    lambda e: _edit(e, lambda d: d["findings"].pop(), status.FINDINGS),  # fewer findings than the result counted
    lambda e: _edit(e, lambda d: d.update(findings=[]), status.FINDINGS),
    lambda e: _edit(e, lambda d: d.update(run_id="20250101-000000"), status.FINDINGS),
    lambda e: _edit(e, lambda d: d["findings"][0].update(priority="P0"), status.FINDINGS),
    lambda e: _edit(e, lambda d: d.update(findings=["x"] * len(FINDINGS)), status.FINDINGS),
])
def test_unreadable_findings_are_never_an_empty_table(tmp_path, damage):
    damage(_record(tmp_path, coverage=CLEAN))
    html = _page(_ctx(tmp_path), "/findings")
    assert "No findings can be shown" in html and "not an all-clear" in html
    assert "No known vulnerabilities were found" not in html


def test_no_findings_reads_clear_only_when_the_scan_is_complete(tmp_path):
    _record(tmp_path, findings=[], coverage=CLEAN)
    assert "No known vulnerabilities were found" in _page(_ctx(tmp_path), "/findings")
    other = tmp_path / "other"
    _record(other, findings=[])
    html = _page(_ctx(other), "/findings")
    assert "the scan is incomplete: this is not an all-clear" in html
    assert "No known vulnerabilities were found" not in html


# --- routing -----------------------------------------------------------------
@pytest.mark.parametrize(("method", "target", "expected"), [
    ("POST", "/", 405), ("DELETE", f"/runs/{KEY}", 405), ("GET", "/nope", 404), ("GET", "/runs/nope", 404),
    ("GET", "/runs/../../etc/passwd", 404), ("GET", "/runs/%2e%2e/%2e%2e/etc/passwd", 404),
    ("GET", f"/runs/{KEY}/findings/extra/more", 404), ("GET", f"/runs/{KEY}/scan.log", 404),
    ("GET", "/runs/", 404), ("GET", "/findings/", 404), ("GET", "/" + "a" * 3000, 414),
    ("GET", "/findings?" + "&".join(f"a{i}=1" for i in range(40)), 400), ("GET", "//[", 400), ("GET", "*", 404),
    ("GET", "/healthz", 200), ("HEAD", "/", 200), ("GET", f"/runs/{KEY}", 200), ("GET", "/runs", 200),
    ("GET", "/style.css", 200),
])
def test_routes(tmp_path, method, target, expected):
    _record(tmp_path)
    resp = _get(_ctx(tmp_path), target, method=method)
    assert resp.status == expected
    if expected == 405:
        assert ("Allow", "GET, HEAD") in resp.headers


@pytest.mark.parametrize(("host", "ok"), [
    ("127.0.0.1:8642", True), ("localhost", True), ("LOCALHOST:8642", True), ("[::1]:8642", True),
    ("192.168.1.20", True), ("status.example.com", True), ("Status.Example.com.:443", True),
    ("evil.example", False), ("", False), ("127.0.0.1.evil.example", False), ("localhost.evil.example:80", False),
    ("::1", False), ("status.example.com@evil.example", False),
])
def test_page_only_answers_to_known_host_names(tmp_path, host, ok):
    ctx = _ctx(tmp_path, hosts={"status.example.com"})
    resp = _get(ctx, "/", host=host)
    assert resp.status == (200 if ok else 421)
    if not ok:
        assert b"VULNSCAN_STATUS_HOSTS" in resp.body and b"evil" not in resp.body  # the name is not echoed
    assert _get(ctx, "/healthz", host=host).status == 200  # liveness probes need no host name


def test_links_are_relative_so_a_path_prefix_proxy_works(tmp_path):
    _record(tmp_path)
    ctx = _ctx(tmp_path)
    assert 'href="./style.css"' in _page(ctx, "/") and f'href="./runs/{KEY}/findings"' in _page(ctx, "/")
    assert 'href="../style.css"' in _page(ctx, f"/runs/{KEY}")
    assert 'href="../../style.css"' in _page(ctx, f"/runs/{KEY}/findings")
    assert 'href="/' not in _page(ctx, "/") + _page(ctx, "/runs") + _page(ctx, f"/runs/{KEY}/findings")


def test_pages_carry_no_script_and_no_inline_style(tmp_path):
    _record(tmp_path)
    ctx = _ctx(tmp_path)
    for target in ("/", "/findings", "/runs", f"/runs/{KEY}"):
        html = _page(ctx, target)
        assert "<script" not in html and " style=" not in html and "javascript:" not in html, target


# --- status.json and live state ----------------------------------------------
def test_status_json(tmp_path):
    _record(tmp_path)
    ctx = _ctx(tmp_path)
    ctx.live.scheduled("0 2 * * 1", ["r1"])
    ctx.live.next_run(datetime(2026, 1, 5, 2, 0))
    doc = json.loads(_get(ctx, "/status.json").body)
    assert doc["state"] == "idle" and doc["schedule"] == "0 2 * * 1" and doc["next_run"].startswith("2026-01-05T02:00")
    last = doc["last_run"]
    assert last["status"] == INCOMPLETE and last["exit_code"] == 3 and last["findings"] == 4
    assert last["known_exploited"] == 1 and last["severity"]["CRITICAL"] == 2 and last["report"] is True
    assert any("osv-scanner" in p for p in last["problems"])
    assert last["repositories"][0] == {"name": "r1", "revision": "r42", "files": 10, "complete": False,
                                       "severity": last["repositories"][0]["severity"], "known_exploited": 1,
                                       "priority_1": 1}


def test_running_scan_is_shown_as_running_and_is_not_the_last_result(tmp_path):
    _record(tmp_path, coverage=CLEAN)
    key = "20260103-000000_r1"
    (tmp_path / status.RESULTS_DIR / key).mkdir()
    ctx = _ctx(tmp_path)
    ctx.live.begin(key, "20260103-000000", ["r1"])
    ctx.live.stage_event("stage:r1", "staging, archive extraction & binary analysis", "start")
    ctx.live.activity("stage:r1", "hashing <42%>")
    doc = json.loads(_get(ctx, "/status.json").body)
    assert doc["state"] == "scanning" and doc["current_run"]["run_id"] == "20260103-000000"
    assert doc["current_run"]["stages"] == ["staging, archive extraction & binary analysis [stage:r1]"]
    assert doc["last_run"]["run_id"] == RUN_ID and doc["last_run"]["status"] == COMPLETE
    html = _page(ctx, "/")
    assert "<b>Scanning</b>" in html and "hashing &lt;42%&gt;" in html and 'content="15"' in html
    assert [r["status"] for r in ctx.store.runs(key)] == [RUNNING, COMPLETE]
    assert "still running" in _page(ctx, f"/runs/{key}")
    ctx.live.end()
    assert json.loads(_get(ctx, "/status.json").body)["state"] == "idle"
    assert [r["status"] for r in ctx.store.runs()] == [INTERRUPTED, COMPLETE]


def test_live_state_follows_the_pipeline_stages():
    status.live.begin("k", "id", ["r1"])
    try:
        with util.stage("vulnerability databases", "db"):
            assert status.live.snapshot()["run"]["stages"][0][0] == "vulnerability databases [db]"
        assert status.live.snapshot()["run"]["stages"] == []
        with pytest.raises(RuntimeError), util.stage("engine self-test", "selftest"):
            raise RuntimeError("boom")
        assert status.live.snapshot()["run"]["stages"] == []
    finally:
        status.live.end()
    assert status.live.snapshot()["run"] is None


# --- downloads ---------------------------------------------------------------
def test_report_download_is_named_after_the_run_not_the_request_or_the_result(tmp_path):
    evidence = _record(tmp_path)
    (tmp_path / "secret.txt").write_text("secret")
    _edit(evidence, lambda d: d.update(report="secret.txt"))  # a tampered result cannot redirect the download
    ctx = _ctx(tmp_path)
    resp = _get(ctx, f"/runs/{KEY}/report")
    assert resp.status == 200 and resp.download == f"vulnscan_r1_{RUN_ID}.xlsx"
    fd, size = ctx.store.open_download(resp.download)
    with os.fdopen(fd, "rb") as fh:
        assert fh.read() == b"PK report " + RUN_ID.encode() and size == len(b"PK report ") + len(RUN_ID)
    assert "Download Excel report (incomplete scan)" in _page(ctx, f"/runs/{KEY}")


def test_sbom_download_only_for_repositories_of_the_run(tmp_path):
    _record(tmp_path)
    (tmp_path / f"vulnscan_r1_{RUN_ID}.cdx.json").write_text("{}")
    ctx = _ctx(tmp_path)
    assert _get(ctx, f"/runs/{KEY}/sbom/r1").download == f"vulnscan_r1_{RUN_ID}.cdx.json"
    assert f'href="./runs/{KEY}/sbom/r1"' in _page(ctx, "/")
    for repo in ("r2", "..", "..%2F..%2Fetc%2Fpasswd", "r1%00", ""):
        assert _get(ctx, f"/runs/{KEY}/sbom/{repo}").status == 404, repo


def test_downloads_stay_inside_the_output_folder(tmp_path):
    out = tmp_path / "out"
    evidence = _record(out)
    (tmp_path / "outside.xlsx").write_text("outside")
    store = status.Store(out)
    for name in ("../outside.xlsx", "/etc/passwd", "..", ".", "", "a/b.xlsx", "a\\b.xlsx", "x\0.xlsx",
                 status.RESULTS_DIR, "missing.xlsx"):
        assert store.open_download(name) is None, name
    # a repository name from an edited result file cannot leave the folder either
    _edit(evidence, lambda d: d["meta"].update(repos=[{"name": "../../outside"}, {"name": "r1"}]))
    run, = store.runs()
    assert store.downloads(run) == {"report": True, "sboms": []}


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="needs O_NOFOLLOW")
def test_symbolic_links_are_never_served_or_read(tmp_path):
    out = tmp_path / "out"
    evidence = _record(out, report=False)
    (tmp_path / "secret").write_text("secret")
    os.symlink(tmp_path / "secret", out / f"vulnscan_r1_{RUN_ID}.xlsx")
    store = status.Store(out)
    run, = store.runs()
    assert store.open_download(store.report_name(run)) is None and store.downloads(run)["report"] is False
    # a result file or a run folder that is a link is not read
    (evidence / status.RESULT).rename(tmp_path / "moved.json")
    os.symlink(tmp_path / "moved.json", evidence / status.RESULT)
    assert status.Store(out).runs()[0]["status"] == UNREADABLE
    os.symlink(evidence, out / status.RESULTS_DIR / "20260109-000000_r1")
    assert status.Store(out).runs()[0]["why"] == "the run folder is a symbolic link"


def test_no_download_for_a_run_without_results(tmp_path):
    status.write_failed(tmp_path / status.RESULTS_DIR / KEY, run_id=RUN_ID, error="boom", meta={"repos": ["r1"]})
    (tmp_path / f"vulnscan_r1_{RUN_ID}.xlsx").write_text("stale")
    ctx = _ctx(tmp_path)
    assert _get(ctx, f"/runs/{KEY}/report").status == 404 and _get(ctx, f"/runs/{KEY}/sbom/r1").status == 404
    assert "Download" not in _page(ctx, f"/runs/{KEY}")


# --- server ------------------------------------------------------------------
@pytest.fixture
def server(tmp_path):
    _record(tmp_path)
    srv = status.serve({"port": 0, "hosts": frozenset()}, tmp_path, bind="127.0.0.1")
    yield srv, f"http://127.0.0.1:{srv.server_address[1]}"
    status.stop(srv)


def _fetch(url: str, method: str = "GET", headers: dict | None = None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never through a proxy
    req = urllib.request.Request(url, method=method, headers=headers or {})  # noqa: S310
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def test_server_serves_pages_with_security_headers(server):
    _, base = server
    code, headers, body = _fetch(base + "/")
    assert code == 200 and b"SCAN INCOMPLETE" in body
    assert "default-src 'none'" in headers["Content-Security-Policy"] and "script-src" not in headers[
        "Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff" and headers["Cache-Control"] == "no-store"
    assert headers["Content-Length"] == str(len(body)) and "Access-Control-Allow-Origin" not in headers
    assert _fetch(base + "/healthz")[2] == b"ok\n"
    assert _fetch(base + "/style.css")[1]["Cache-Control"] == "max-age=300"
    code, headers, body = _fetch(base + "/", method="HEAD")
    assert code == 200 and body == b"" and int(headers["Content-Length"]) > 0


def test_server_refuses_writes_and_foreign_hosts(server):
    _, base = server
    assert _fetch(base + "/", method="POST")[0] == 405
    assert _fetch(base + "/", method="DELETE")[0] == 405
    assert _fetch(base + "/", headers={"Host": "evil.example"})[0] == 421
    assert _fetch(base + "/runs/..%2F..%2Fetc%2Fpasswd")[0] == 404


def test_server_streams_the_report(server, tmp_path):
    _, base = server
    code, headers, body = _fetch(f"{base}/runs/{KEY}/report")
    assert code == 200 and body == (tmp_path / f"vulnscan_r1_{RUN_ID}.xlsx").read_bytes()
    assert headers["Content-Disposition"] == f'attachment; filename="vulnscan_r1_{RUN_ID}.xlsx"'
    assert headers["Content-Type"] == status.XLSX and headers["X-Content-Type-Options"] == "nosniff"
    code, headers, body = _fetch(f"{base}/runs/{KEY}/report", method="HEAD")
    assert code == 200 and body == b"" and headers["Content-Length"] == str(len(b"PK report ") + len(RUN_ID))
    (tmp_path / f"vulnscan_r1_{RUN_ID}.xlsx").unlink()
    assert _fetch(f"{base}/runs/{KEY}/report")[0] == 404


def test_server_answers_500_when_the_status_cannot_be_determined(server, monkeypatch):
    srv, base = server

    def denied(running=""):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(srv.ctx.store, "runs", denied)
    code, _, body = _fetch(base + "/")
    assert code == 500 and b"could not be determined" in body
    assert _fetch(base + "/healthz")[0] == 200


def test_server_feeds_log_lines_of_the_running_scan_to_the_page(server, caplog):
    _, base = server
    caplog.set_level("INFO", logger="vulnscan")
    status.live.begin("20260103-000000_r1", "20260103-000000", ["r1"])
    try:
        util.log.info("svn update 42%%", extra={"stage": "svn:r1"})
        assert b"svn update 42%" in _fetch(base + "/")[2]
    finally:
        status.live.end()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
def test_forked_workers_do_not_keep_the_listening_socket(server):
    srv, _ = server
    pid = os.fork()
    if pid == 0:  # the child reports through its exit code
        os._exit(0 if srv.socket.fileno() == -1 and not status._servers else 1)
    assert os.waitpid(pid, 0)[1] == 0
    assert srv.socket.fileno() != -1  # the parent keeps listening


# --- configuration and CLI -----------------------------------------------------
def test_config(monkeypatch):
    assert status.config() is None
    monkeypatch.setenv("VULNSCAN_STATUS_PORT", " 8642 ")
    monkeypatch.setenv("VULNSCAN_STATUS_HOSTS", "Status.Example.com, proxy.lan.")
    assert status.config() == {"port": 8642, "hosts": frozenset({"status.example.com", "proxy.lan"})}
    for bad in ("80", "0", "65536", "http", "8642.5", "-1"):
        monkeypatch.setenv("VULNSCAN_STATUS_PORT", bad)
        with pytest.raises(status.StatusConfigError):
            status.config()


def test_cli_rejects_a_bad_status_port_in_scheduled_mode_only(monkeypatch, tmp_path):
    monkeypatch.setenv("VULNSCAN_REPOS", "app_2026=https://svn.example.com/a")
    monkeypatch.setenv("VULNSCAN_STATUS_PORT", "80")
    assert cli.main(["--app_2026", "--output", str(tmp_path), "--schedule", "0 2 * * 1"]) == 2
    monkeypatch.setattr(cli, "run_once", lambda *a: 7)  # a manual run never reads the setting
    assert cli.main(["--app_2026", "--output", str(tmp_path)]) == 7


def test_cli_fails_at_start_when_the_status_port_is_taken(monkeypatch, tmp_path):
    monkeypatch.setenv("VULNSCAN_REPOS", "app_2026=https://svn.example.com/a")
    monkeypatch.setenv("VULNSCAN_STATUS_PORT", "8642")

    def taken(cfg, output):
        raise OSError(98, "Address already in use")

    monkeypatch.setattr(status, "serve", taken)
    assert cli.main(["--app_2026", "--output", str(tmp_path), "--schedule", "0 2 * * 1"]) == 2


def test_scheduler_serves_the_page_and_stops_it(monkeypatch, tmp_path):
    monkeypatch.setenv("VULNSCAN_REPOS", "app_2026=https://svn.example.com/a")
    monkeypatch.setenv("VULNSCAN_STATUS_PORT", "8642")
    started, real = [], status.serve
    monkeypatch.setattr(status, "serve", lambda cfg, out: started.append(real({**cfg, "port": 0}, out, "127.0.0.1"))
                        or started[0])

    def loop(args, repos, notes, argv, cron):
        base = f"http://127.0.0.1:{started[0].server_address[1]}"
        assert json.loads(_fetch(base + "/status.json")[2])["schedule"] == "0 2 * * 1"

    monkeypatch.setattr(cli, "_schedule_loop", loop)
    assert cli.main(["--app_2026", "--output", str(tmp_path), "--schedule", "0 2 * * 1"]) == 0
    assert started[0].socket.fileno() == -1 and not status._servers  # closed when the scheduler stops


def _scan(monkeypatch, tmp_path, coverage, findings=FINDINGS):
    """cli.run_once with the scanners replaced: everything from merging to the result files is real."""
    monkeypatch.setattr(scanners, "tool_versions", lambda: {"grype": "0.0.0"})
    monkeypatch.setattr(scanners, "update_databases", lambda offline: ({"grype DB": "built today"}, []))
    monkeypatch.setattr(scanners, "selftest", lambda evidence, offline: {})
    monkeypatch.setattr(enrich, "eol_status", lambda components, offline: ([], []))
    monkeypatch.setattr(cli, "scan_repo", lambda repo, args, evidence: ([dict(f) for f in findings], [], [],
                                                                        dict(coverage[0])))
    repos = {"r1": svn.Repo("r1", "https://svn.example.com/r1")}
    _, args = cli.parse(["--r1", "--output", str(tmp_path)], repos)
    return cli.run_once(args, repos, [], ["--r1"])


def test_scan_records_its_result(monkeypatch, tmp_path):
    assert _scan(monkeypatch, tmp_path, CLEAN) == 0
    store = status.Store(tmp_path)
    run, = store.runs()
    assert run["status"] == COMPLETE and run["view"]["exit_code"] == 0 and run["view"]["total"] == len(FINDINGS)
    assert len(store.findings(run)) == len(FINDINGS) and store.downloads(run)["report"] is True
    doc = json.loads((tmp_path / status.RESULTS_DIR / run["key"] / status.RESULT).read_text())
    assert doc["report"] == store.report_name(run) and doc["meta"]["incomplete"] is False
    assert status.live.snapshot()["run"] is None


def test_incomplete_scan_records_exit_code_3(monkeypatch, tmp_path):
    assert _scan(monkeypatch, tmp_path, COVERAGE) == 3
    run, = status.Store(tmp_path).runs()
    assert run["status"] == INCOMPLETE and run["view"]["exit_code"] == 3


def test_scan_whose_result_cannot_be_recorded_fails(monkeypatch, tmp_path):
    def full(*a, **kw):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(status, "write_result", full)
    assert _scan(monkeypatch, tmp_path, CLEAN) == 3
    assert status.Store(tmp_path).runs()[0]["status"] == INTERRUPTED  # no result file: never shown as complete


def test_crashed_scan_is_recorded_as_failed(monkeypatch, tmp_path):
    def crash(*a, **kw):
        raise RuntimeError("svn checkout failed <b>")

    monkeypatch.setattr(cli, "banner", crash)
    assert _scan(monkeypatch, tmp_path, CLEAN) == 3
    run, = status.Store(tmp_path).runs()
    assert run["status"] == FAILED and run["view"]["error"] == "svn checkout failed <b>"
    assert run["view"]["repo_names"] == ["r1"] and status.live.snapshot()["run"] is None
    assert "svn checkout failed &lt;b&gt;" in _page(_ctx(tmp_path), "/")


def test_scheduled_run_that_cannot_start_is_recorded_as_failed(tmp_path):
    repos = {"r1": svn.Repo("r1", "https://svn.example.com/r1")}
    _, args = cli.parse(["--r1", "--output", str(tmp_path)], repos)
    cli._scheduled(args, {}, [], ["--r1", "--scheduled"])  # the repository was removed from the configuration
    run, = status.Store(tmp_path).runs()
    assert run["status"] == FAILED and "configured repositories disappeared: r1" in run["view"]["error"]
