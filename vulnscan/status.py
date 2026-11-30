"""Status page for scheduled mode: per-run result files, live scheduler state and a small read-only HTTP server.

Every run records its result in its evidence folder (result.json, findings.json). The page only ever reads those
files, so it shows the same thing before and after a restart, and a run without a readable result is shown as
such, never as complete.

The server has no login: publish its port only where it may be read (see README, "Status page").

Configuration (environment, only read in scheduled mode):
  VULNSCAN_STATUS_PORT   port to listen on (1024-65535); not set = no status page
  VULNSCAN_STATUS_HOSTS  host names the page may be opened under besides localhost and IP addresses
                         (comma separated), e.g. the name of a reverse proxy
"""
from __future__ import annotations

import errno
import ipaddress
import json
import logging
import math
import os
import re
import stat
import threading
import time
import traceback
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__, statuspage, util
from .report import PRIO, SEV_RANK, SEVS
from .statuspage import COMPLETE, FAILED, INCOMPLETE, INTERRUPTED, RUNNING, UNREADABLE, WITH_RESULTS
from .util import log

SCHEMA = 1
RESULTS_DIR, RESULT, FINDINGS = "vulnscan-results", "result.json", "findings.json"
RUN_DIR = re.compile(r"^(\d{8}-\d{6})_(.+)$")  # <run id>_<selection>, as created by cli.run_once
MAX_RUNS = 50  # newest runs listed
MAX_RESULT_BYTES = 32 * 1024 * 1024
MAX_FINDINGS_BYTES = 1024 ** 3
MAX_LISTED = 200  # rows of any one summary table
PAGE_SIZE = 100
MAX_TARGET = 2000
MAX_CONNECTIONS = 16
TIMEOUT = 15  # seconds a client may take to send its request or accept the response
# Every interface of the container: who can reach the port is decided by how it is published (compose.yaml
# publishes it on the host's loopback address only).
BIND = "0.0.0.0"  # noqa: S104
TAG = {"stage": "status"}
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
HEADERS = (
    ("Content-Security-Policy",
     "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
)


class StatusConfigError(ValueError):
    pass


class ResultError(ValueError):
    """A result file that cannot be trusted: such a run is shown as unreadable, never as complete."""


def config() -> dict | None:
    """Listener settings, or None when no status page is wanted."""
    raw = os.environ.get("VULNSCAN_STATUS_PORT", "").strip()
    if not raw:
        return None
    try:
        port = int(raw)
    except ValueError:
        raise StatusConfigError(f"{raw!r} is not a port number") from None
    if not 1024 <= port <= 65535:
        raise StatusConfigError(f"port {port} is out of range (1024-65535: the scanner does not run as root)")
    hosts = re.split(r"[,;\s]+", os.environ.get("VULNSCAN_STATUS_HOSTS", ""))
    return {"port": port, "hosts": frozenset(h.lower().rstrip(".") for h in hosts if h)}


# --- writing results ---------------------------------------------------------
def _jsonable(value):
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if isinstance(value, Path):
        return str(value)
    raise TypeError(f"{type(value).__name__} cannot be written to a result file")


def _write_json(path: Path, doc: dict) -> None:
    """Atomic, so a reader never sees half a file. ASCII output: file names may hold undecodable bytes."""
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="ascii") as fh:
        json.dump(doc, fh, default=_jsonable, separators=(",", ":"))
    os.replace(tmp, path)


def write_result(evidence: Path, *, run_id: str, exit_code: int, summary: dict, meta: dict, coverage: list,
                 findings: list, upgrades: list, report: str, sboms: list[str]) -> None:
    """Record a finished scan. result.json is written last: without it the run counts as not recorded."""
    _write_json(evidence / FINDINGS, {"schema": SCHEMA, "run_id": run_id, "findings": findings,
                                      "upgrades": list(upgrades)})
    _write_json(evidence / RESULT, {
        "schema": SCHEMA, "run_id": run_id, "status": COMPLETE if summary["status_ok"] else INCOMPLETE,
        "exit_code": exit_code, "error": "", "report": report, "sboms": sboms, "summary": summary, "meta": meta,
        "coverage": coverage})


def write_failed(evidence: Path, *, run_id: str, error: str, meta: dict) -> None:
    """Record a run that produced no results (crash, or a scheduled run that could not start)."""
    evidence.mkdir(parents=True, exist_ok=True)
    _write_json(evidence / RESULT, {"schema": SCHEMA, "run_id": run_id, "status": FAILED, "exit_code": 3,
                                    "error": error, "meta": meta})


# --- reading results ---------------------------------------------------------
def _open_regular(path: Path) -> tuple[int, os.stat_result]:
    """Open a file for reading; a symbolic link or anything but a regular file is refused."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise OSError(errno.EINVAL, "not a regular file", str(path))
    return fd, st


def _read_json(path: Path, limit: int) -> tuple[tuple, object]:
    fd, st = _open_regular(path)
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ResultError("file too large")
    try:
        return (st.st_mtime_ns, st.st_size), json.loads(data)
    except ValueError:  # includes undecodable bytes
        raise ResultError("not valid JSON (truncated?)") from None


def _s(value, limit: int = 2000) -> str:
    return "" if value is None else str(value)[:limit]


def _n(value) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ResultError("a number is missing or malformed")
    return int(value)


def _f(value) -> float | None:
    ok = isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    return float(value) if ok else None


def _d(value) -> dict:
    if not isinstance(value, dict):
        raise ResultError("an object is missing or malformed")
    return value


def _l(value) -> list:
    if not isinstance(value, list):
        raise ResultError("a list is missing or malformed")
    return value


def _tuples(value, size: int) -> list[list]:
    rows = [_l(r) for r in _l(value or [])]
    if any(len(r) != size for r in rows):
        raise ResultError("a coverage entry is malformed")
    return rows[:MAX_LISTED]


def _view(doc: dict) -> dict:
    """The typed, bounded subset of result.json that the page shows. Raises ResultError on anything unexpected, so
    rendering never has to deal with a malformed file (it lives in the mounted folder and could be edited)."""
    meta = _d(doc.get("meta") or {})
    code = doc.get("exit_code")
    view = {
        "started": _s(meta.get("started"), 60), "finished": _s(meta.get("finished"), 60),
        "duration": _s(meta.get("duration"), 30), "command": _s(meta.get("command")),
        "exit_code": code if isinstance(code, int) and not isinstance(code, bool) else None,
        "error": _s(doc.get("error")),
        "repo_names": [_s(r.get("name") if isinstance(r, dict) else r, 200)
                       for r in _l(meta.get("repos") or [])][:MAX_LISTED],
    }
    if doc["status"] == FAILED:
        return view
    s = _d(doc.get("summary"))
    problems = [_s(p) for p in _l(s.get("problems"))]
    if (doc["status"] == COMPLETE) != (s.get("status_ok") is True and not problems):
        raise ResultError("status and problems contradict each other")

    def sev(counts) -> dict:
        counts = _d(counts or {})
        return {k: _n(counts.get(k, 0)) for k in SEVS}

    upgrades = _l(s.get("upgrades") or [])
    view.update(
        problems=problems, total=_n(s.get("total")), p1=_n(s.get("p1")), kev=_n(s.get("kev")), eol=_n(s.get("eol")),
        sev=sev(s.get("sev")),
        repos=[{"name": _s(r.get("name"), 200), "revision": _s(r.get("revision"), 40), "files": _n(r.get("files", 0)),
                "sev": sev(r.get("sev")), "kev": _n(r.get("kev", 0)), "p1": _n(r.get("p1", 0)),
                "ok": r.get("ok") is True} for r in map(_d, _l(s.get("per_repo")))][:MAX_LISTED],
        components=[{"name": _s(c.get("name"), 200), "version": _s(c.get("version"), 80), "vulns": _n(c.get("vulns")),
                     "critical": _n(c.get("critical", 0)), "high": _n(c.get("high", 0)), "kev": _n(c.get("kev", 0)),
                     "files": _n(c.get("files", 0))} for c in map(_d, _l(s.get("top_components") or []))][:MAX_LISTED],
        kev_list=[{"id": _s(k.get("id"), 80), "component": _s(k.get("component"), 200),
                   "version": _s(k.get("version"), 80), "title": _s(k.get("title"), 400)}
                  for k in map(_d, _l(s.get("kev_list") or []))][:MAX_LISTED],
        upgrades=[{"component": _s(u.get("component"), 200), "version": _s(u.get("version"), 80),
                   "target": _s(u.get("target"), 80), "label": _s(u.get("label"), 40), "step": _s(u.get("step"), 20),
                   "vulns": _n(u.get("vulns", 0)), "priority": _s(u.get("priority"), 4),
                   "verdict": _s(u.get("verdict"), 20)} for u in map(_d, upgrades[:MAX_LISTED])],
        upgrades_more=max(0, len(upgrades) - MAX_LISTED),
        advised=_n(_d(s.get("upgrade_counts") or {}).get("advised", 0)) > 0,
        eol_items=[{"product": _s(i.get("product"), 200), "version": _s(i.get("version"), 80),
                    "eol_date": _s(i.get("eol_date"), 40), "files": _n(i.get("files", 0))}
                   for i in map(_d, _l(s.get("eol_items") or []))][:MAX_LISTED],
        coverage=[{"repo": _s(c.get("repo"), 200), "error": _s(c.get("error")),
                   "engines": [{"name": _s(name, 60), "status": _s(_d(e).get("status"), 20),
                                "duration": _s(e.get("duration"), 20), "error": _s(e.get("error"))}
                               for name, e in _d(c.get("engines") or {}).items()],
                   "archive_failures": [(_s(p), _s(why)) for p, why in _tuples(c.get("archive_failures"), 2)],
                   "acknowledged": [(_s(p), _s(why), _s(reason))
                                    for p, why, reason in _tuples(c.get("archives_acknowledged"), 3)],
                   "excluded": [(_s(p), _n(n), _s(reason)) for p, n, reason in _tuples(c.get("excluded"), 3)]}
                  for c in map(_d, _l(doc.get("coverage")))][:MAX_LISTED],
        tools=[(_s(k, 60), _s(v, 200)) for k, v in _d(meta.get("tools") or {}).items()],
        databases=[(_s(k, 60), _s(v, 200)) for k, v in _d(meta.get("databases") or {}).items() if "source" not in k],
    )
    return view


def _row(f) -> dict:
    """One finding as the table shows it; the sort key and search text are prepared once."""
    f = _d(f)
    severity = _s(f.get("severity")).upper()
    priority = _s(f.get("priority"))
    if severity not in SEV_RANK or priority not in PRIO:
        raise ResultError("a finding has no valid severity or priority")
    row = {
        "repo": _s(f.get("repo"), 200), "path": _s(f.get("path")), "component": _s(f.get("component"), 200),
        "version": _s(f.get("version"), 80), "vuln_id": _s(f.get("vuln_id"), 80), "severity": severity,
        "priority": priority, "cvss": _f(f.get("cvss_score")), "epss": _f(f.get("epss")), "kev": bool(f.get("kev")),
        "fixed": _s(f.get("fixed"), 200),
        "title": " ".join(_s(f.get("title") or f.get("description"), 400).split()),
    }
    aliases = f.get("aliases") if isinstance(f.get("aliases"), list) else []
    row["text"] = " ".join([row["component"], row["version"], row["vuln_id"], row["path"],
                            *(_s(a, 80) for a in aliases[:20])]).casefold()
    return row


def _sort_key(r: dict) -> tuple:  # the order of the report's Findings sheet
    return PRIO.index(r["priority"]), SEV_RANK[r["severity"]], -(r["cvss"] or 0), r["repo"], r["path"], r["vuln_id"]


class Store:
    """Reads the runs recorded below <output>/vulnscan-results. Nothing from a request ever becomes a path: runs
    are looked up by the name of their folder, and downloads are named after it."""

    def __init__(self, output: Path):
        self.output = output
        self.root = output / RESULTS_DIR
        self._lock = threading.Lock()
        self._runs: dict[str, tuple[tuple, dict]] = {}
        self._rows: OrderedDict[str, tuple[tuple, list]] = OrderedDict()

    def runs(self, running: str = "") -> list[dict]:
        """The newest runs, newest first. running: the folder of the scan in progress (it has no result yet)."""
        try:
            names = os.listdir(self.root)
        except FileNotFoundError:
            return []
        keys = sorted((n for n in names if RUN_DIR.match(n)), reverse=True)[:MAX_RUNS]
        with self._lock:
            for stale in set(self._runs) - set(keys):
                del self._runs[stale]
        return [self._run(key, key == running) for key in keys]

    def _run(self, key: str, running: bool) -> dict:
        run_id, selection = RUN_DIR.match(key).groups()
        try:
            started = datetime.strptime(run_id, "%Y%m%d-%H%M%S")  # run ids are local time
            when, epoch = started.strftime("%Y-%m-%d %H:%M"), started.timestamp()
        except (ValueError, OverflowError, OSError):
            when, epoch = run_id, None
        run = {"key": key, "run_id": run_id, "selection": selection, "when": when, "epoch": epoch,
               "status": RUNNING, "view": None, "why": "", "stamp": None}
        if running:
            return run
        path = self.root / key / RESULT
        try:
            if os.path.islink(self.root / key):
                raise ResultError("the run folder is a symbolic link")
            fd, st = _open_regular(path)
            os.close(fd)
            stamp = (st.st_mtime_ns, st.st_size)
            with self._lock:
                cached = self._runs.get(key)
            if cached and cached[0] == stamp:
                return cached[1]
            stamp, doc = _read_json(path, MAX_RESULT_BYTES)
            doc = _d(doc)
            if doc.get("schema") != SCHEMA:
                raise ResultError(f"unknown result format {_s(doc.get('schema'), 20)!r}")
            if doc.get("run_id") != run_id or doc.get("status") not in (COMPLETE, INCOMPLETE, FAILED):
                raise ResultError("run id or status is missing or wrong")
            run.update(status=doc["status"], view=_view(doc), stamp=stamp)
        except FileNotFoundError:
            return run | {"status": INTERRUPTED}
        except ResultError as exc:
            return run | {"status": UNREADABLE, "why": str(exc)}
        except (AttributeError, KeyError, TypeError, ValueError):
            return run | {"status": UNREADABLE, "why": "unexpected content"}
        except OSError as exc:
            return run | {"status": UNREADABLE, "why": exc.strerror or "cannot be opened"}
        with self._lock:
            self._runs[key] = (stamp, run)
        return run

    def findings(self, run: dict) -> list[dict]:
        """The sorted findings of a run with results. Raises ResultError when findings.json cannot be trusted:
        the caller must then say so instead of showing an empty table."""
        key = run["key"]
        path = self.root / key / FINDINGS
        try:
            fd, st = _open_regular(path)
            os.close(fd)
            stamp = (st.st_mtime_ns, st.st_size, run["stamp"])
            with self._lock:
                cached = self._rows.get(key)
                if cached and cached[0] == stamp:
                    self._rows.move_to_end(key)
                    return cached[1]
            _, doc = _read_json(path, MAX_FINDINGS_BYTES)
            doc = _d(doc)
            if doc.get("schema") != SCHEMA or doc.get("run_id") != run["run_id"]:
                raise ResultError("findings.json does not belong to this result")
            rows = sorted((_row(f) for f in _l(doc.get("findings"))), key=_sort_key)
        except ResultError:
            raise
        except (AttributeError, KeyError, TypeError, ValueError):
            raise ResultError("findings.json has unexpected content") from None
        except OSError as exc:
            raise ResultError(f"findings.json cannot be read ({exc.strerror or 'error'})") from None
        if len(rows) != run["view"]["total"]:
            raise ResultError(f"findings.json holds {len(rows):,} findings, the result says {run['view']['total']:,}")
        with self._lock:
            self._rows[key] = (stamp, rows)
            while len(self._rows) > 2:  # the latest run plus one older run being browsed
                self._rows.popitem(last=False)
        return rows

    # downloads: the names are rebuilt from the run folder, never read from the request or from result.json
    def report_name(self, run: dict) -> str:
        return f"vulnscan_{run['selection']}_{run['run_id']}.xlsx"

    def sbom_name(self, run: dict, repo: str) -> str:
        return f"vulnscan_{repo}_{run['run_id']}.cdx.json"

    def open_download(self, name: str) -> tuple[int, int] | None:
        """(file descriptor, size) of a regular file directly inside the output folder, else None."""
        if not name or name != os.path.basename(name) or "\\" in name or "\0" in name or name in (".", ".."):
            return None
        try:
            fd, st = _open_regular(self.output / name)
        except (OSError, ValueError):
            return None
        return fd, st.st_size

    def _exists(self, name: str) -> bool:
        found = self.open_download(name)
        if found:
            os.close(found[0])
        return bool(found)

    def downloads(self, run: dict | None) -> dict:
        """What can be downloaded for a run: {"report": bool, "sboms": [repository names]}."""
        if run is None or run["status"] not in WITH_RESULTS:
            return {"report": False, "sboms": []}
        return {"report": self._exists(self.report_name(run)),
                "sboms": [r for r in run["view"]["repo_names"] if self._exists(self.sbom_name(run, r))]}


# --- live state --------------------------------------------------------------
class Live:
    """What the scheduler is doing right now (the results themselves come from the result files)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._started = time.time()
        self._schedule = ""
        self._selected: list[str] = []
        self._next: datetime | None = None
        self._run: dict | None = None
        self._activity: tuple | None = None

    def scheduled(self, schedule: str, selected: list[str]) -> None:
        with self._lock:
            self._schedule, self._selected = schedule, list(selected)

    def next_run(self, when: datetime | None) -> None:
        with self._lock:
            self._next = when

    def begin(self, key: str, run_id: str, selected: list[str]) -> None:
        with self._lock:
            self._run = {"key": key, "run_id": run_id, "started": time.time(), "stages": {}}
            self._selected, self._activity = list(selected), None

    def end(self) -> None:
        with self._lock:
            self._run = None

    def stage_event(self, tag: str, name: str, event: str) -> None:
        with self._lock:
            if self._run is None:
                return
            if event == "start":
                self._run["stages"][(tag, name)] = time.time()
            else:
                self._run["stages"].pop((tag, name), None)

    def activity(self, tag: str, message: str) -> None:
        with self._lock:
            if self._run is not None:
                self._activity = (time.time(), tag, message[:300])

    def snapshot(self) -> dict:
        with self._lock:
            run = self._run and {**self._run, "stages": [(f"{name} [{tag}]" if tag else name, since)
                                                         for (tag, name), since in self._run["stages"].items()]}
            return {"version": __version__, "started": self._started, "now": time.time(), "tz": time.strftime("%Z"),
                    "schedule": self._schedule, "selected": list(self._selected), "next_run": self._next,
                    "run": run, "activity": self._activity if run else None}

    def _after_fork(self) -> None:
        self._lock = threading.Lock()  # the parent's lock may have been held by another thread


live = Live()
util.stage_listeners.append(live.stage_event)


class _Activity(logging.Handler):
    """Feeds the latest log line of the running scan to the page."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            live.activity(getattr(record, "stage", "") or "main", record.getMessage())
        except Exception:  # noqa: BLE001 - same contract as every logging handler
            self.handleError(record)


# --- requests ----------------------------------------------------------------
@dataclass
class Context:
    store: Store
    hosts: frozenset = frozenset()
    live: Live = field(default_factory=lambda: live)


@dataclass
class Response:
    status: int
    ctype: str
    body: bytes = b""
    headers: tuple = ()
    download: str = ""  # name of a file in the output folder to send instead of body


def _text(status: int, message: str, headers: tuple = ()) -> Response:
    return Response(status, "text/plain; charset=utf-8", (message + "\n").encode(), headers)


def _html(document: str) -> Response:
    # "replace": paths with undecodable bytes carry lone surrogates
    return Response(200, "text/html; charset=utf-8", document.encode("utf-8", "replace"))


def host_allowed(host: str, extra: frozenset) -> bool:
    """True for localhost, an IP address or a configured name. A page without a login must not answer to any
    other name: a website the reader has open could otherwise point its own name at this server and read the
    page through the browser (DNS rebinding)."""
    host = host.strip().lower()
    if host.startswith("["):
        name = host[1:].partition("]")[0]
    else:
        name, _, port = host.rpartition(":")
        if not name or not port.isdigit():
            name = host
    name = name.rstrip(".")
    if name == "localhost" or name in extra:
        return True
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def _filters(query: dict, repos: list[str]) -> dict:
    def one(name: str) -> str:
        return (query.get(name) or [""])[0]

    page = one("page")
    return {"repo": one("repo") if one("repo") in repos else "",
            "severity": one("severity") if one("severity") in SEVS else "",
            "priority": one("priority") if one("priority") in PRIO else "",
            "kev": one("kev") == "1", "q": " ".join(one("q").split())[:100],
            "page": int(page) if page.isascii() and page.isdigit() and len(page) < 7 else 1}


def _matches(row: dict, flt: dict, needle: str) -> bool:
    return ((not flt["repo"] or row["repo"] == flt["repo"])
            and (not flt["severity"] or row["severity"] == flt["severity"])
            and (not flt["priority"] or row["priority"] == flt["priority"])
            and (not flt["kev"] or row["kev"]) and needle in row["text"])


def _findings(run: dict | None, query: dict, ctx: Context, root: str) -> Response:
    if run is None:
        return _html(statuspage.findings_page(None, root))
    if run["status"] not in WITH_RESULTS:
        return _html(statuspage.findings_page(run, root, why="this run recorded no results"))
    try:
        rows = ctx.store.findings(run)
    except ResultError as exc:
        return _html(statuspage.findings_page(run, root, why=str(exc)))
    repos = sorted({r["repo"] for r in rows})
    flt = _filters(query, repos)
    needle = flt["q"].casefold()
    matching = [r for r in rows if _matches(r, flt, needle)]
    pages = max(1, math.ceil(len(matching) / PAGE_SIZE))
    page_no = min(max(1, flt["page"]), pages)
    return _html(statuspage.findings_page(
        run, root, rows=matching[(page_no - 1) * PAGE_SIZE:page_no * PAGE_SIZE], matching=len(matching),
        total=len(rows), flt=flt, page_no=page_no, pages=pages, repos=repos, page_size=PAGE_SIZE))


def _run_json(run: dict, files: dict) -> dict:
    v = run["view"] or {}
    out = {"key": run["key"], "run_id": run["run_id"], "repositories_selected": run["selection"],
           "status": run["status"], "started": v.get("started") or run["when"], "finished": v.get("finished", ""),
           "duration": v.get("duration", ""), "exit_code": v.get("exit_code"),
           "error": v.get("error", "") or run["why"]}
    if run["status"] in WITH_RESULTS:
        out.update(problems=v["problems"], findings=v["total"], severity=v["sev"], priority_1=v["p1"],
                   known_exploited=v["kev"], end_of_life=v["eol"], databases=dict(v["databases"]),
                   report=files["report"],
                   repositories=[{"name": r["name"], "revision": r["revision"], "files": r["files"],
                                  "complete": r["ok"], "severity": r["sev"], "known_exploited": r["kev"],
                                  "priority_1": r["p1"]} for r in v["repos"]])
    return out


def _status_json(snap: dict, last: dict | None, files: dict) -> Response:
    def iso(epoch: float) -> str:
        return datetime.fromtimestamp(epoch).astimezone().isoformat(timespec="seconds")

    run = snap["run"]
    doc = {
        "vulnscan": snap["version"], "time": iso(snap["now"]), "started": iso(snap["started"]),
        "state": "scanning" if run else "idle", "schedule": snap["schedule"], "repositories": snap["selected"],
        "next_run": snap["next_run"].astimezone().isoformat(timespec="seconds") if snap["next_run"] else None,
        "current_run": run and {"key": run["key"], "run_id": run["run_id"], "started": iso(run["started"]),
                                "stages": [name for name, _ in run["stages"]]},
        "last_run": last and _run_json(last, files),
    }
    return Response(200, "application/json", json.dumps(doc, indent=1).encode() + b"\n")


def route(method: str, target: str, host: str, ctx: Context) -> Response:
    """Answer one request. Pure apart from reading the result files, so it is tested and fuzzed without a socket."""
    if method not in ("GET", "HEAD"):
        return _text(405, "method not allowed: this page is read-only", (("Allow", "GET, HEAD"),))
    if len(target) > MAX_TARGET:
        return _text(414, "request target too long")
    try:
        url = urlsplit(target)
        query = parse_qs(url.query, max_num_fields=20)
    except ValueError:
        return _text(400, "bad request")
    segments = [unquote(s) for s in url.path.split("/") if s]
    if segments == ["healthz"]:
        return _text(200, "ok")
    if not host_allowed(host, ctx.hosts):
        return _text(421, "this status page is not served under that host name: open it by IP address, or add "
                          "the name to VULNSCAN_STATUS_HOSTS")
    if url.path.endswith("/") and segments:  # relative links only work from the canonical address
        return _text(404, "not found")
    if segments == ["style.css"]:
        return Response(200, "text/css; charset=utf-8", statuspage.CSS.encode(),
                        (("Cache-Control", "max-age=300"),))

    root = "../" * (len(segments) - 1) or "./"
    snap = ctx.live.snapshot()
    runs = ctx.store.runs(snap["run"]["key"] if snap["run"] else "")
    last = next((r for r in runs if r["status"] != RUNNING), None)
    if not segments:
        results = next((r for r in runs if r["status"] in WITH_RESULTS), None)
        return _html(statuspage.overview(snap, last, results, ctx.store.downloads(last), root))
    if segments == ["status.json"]:
        return _status_json(snap, last, ctx.store.downloads(last))
    if segments == ["findings"]:
        return _findings(last, query, ctx, root)
    if segments == ["runs"]:
        return _html(statuspage.runs_page(runs, root))
    if segments[0] != "runs" or len(segments) > 4:
        return _text(404, "not found")

    run = next((r for r in runs if r["key"] == segments[1]), None)
    rest = segments[2:]
    if run is None:
        return _text(404, "not found")
    if not rest:
        return _html(statuspage.run_page(run, ctx.store.downloads(run), root))
    if rest == ["findings"]:
        return _findings(run, query, ctx, root)
    if run["status"] in WITH_RESULTS:
        if rest == ["report"]:
            return Response(200, XLSX, download=ctx.store.report_name(run))
        if len(rest) == 2 and rest[0] == "sbom" and rest[1] in run["view"]["repo_names"]:
            return Response(200, "application/vnd.cyclonedx+json", download=ctx.store.sbom_name(run, rest[1]))
    return _text(404, "not found")


# --- server ------------------------------------------------------------------
class _Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "vulnscan", ""
    timeout = TIMEOUT

    def _handle(self) -> None:
        ctx: Context = self.server.ctx
        try:
            resp = route(self.command, self.path, self.headers.get("Host", ""), ctx)
        except Exception as exc:  # noqa: BLE001 - a broken page must say so, not take the scanner down with it
            log.error("status page: %s %s", type(exc).__name__, exc, extra=TAG)
            log.debug(traceback.format_exc(), extra=TAG)
            resp = _text(500, "the status could not be determined - see the container log")
        fd, size = -1, len(resp.body)
        if resp.download:
            found = ctx.store.open_download(resp.download)
            if found is None:
                resp = _text(404, "this file is no longer in the output folder")
                size = len(resp.body)
            else:
                fd, size = found
        try:
            headers = {"Content-Type": resp.ctype, "Content-Length": str(size), **dict(HEADERS),
                       "Cache-Control": "no-store", **dict(resp.headers)}
            if fd >= 0:
                safe = re.sub(r"[^A-Za-z0-9._+-]", "_", resp.download)
                headers["Content-Disposition"] = f'attachment; filename="{safe}"'
            self.send_response(resp.status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command == "HEAD":
                return
            if fd < 0:
                self.wfile.write(resp.body)
                return
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                while chunk := fh.read(64 * 1024):
                    self.wfile.write(chunk)
        finally:
            if fd >= 0:
                os.close(fd)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _handle

    def log_message(self, format, *args) -> None:
        log.debug("%s %s", self.address_string(), format % args, extra=TAG)


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, ctx: Context):
        self.ctx = ctx
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, _Handler)

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):  # busy: drop the connection instead of queueing threads
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address) -> None:  # a client that went away is not worth a traceback
        log.debug("status page: connection from %s failed\n%s", client_address[0], traceback.format_exc(), extra=TAG)


_servers: list[_Server] = []


def _after_fork() -> None:
    """Worker processes analyse untrusted files: they must not keep the listening socket."""
    live._after_fork()
    for server in _servers:
        try:
            server.socket.close()
        except OSError:
            pass
    _servers.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def serve(cfg: dict, output: Path, bind: str = BIND) -> _Server:
    """Start the status page on a background thread. Raises OSError when the port cannot be used."""
    server = _Server((bind, cfg["port"]), Context(Store(output), cfg["hosts"]))
    _servers.append(server)
    handler = _Activity(level=logging.INFO)
    server.activity_handler = handler
    logging.getLogger("vulnscan").addHandler(handler)
    threading.Thread(target=server.serve_forever, name="status-page", daemon=True).start()
    return server


def stop(server: _Server) -> None:
    util.remove_handler(server.activity_handler)
    server.shutdown()
    server.server_close()
    if server in _servers:
        _servers.remove(server)
