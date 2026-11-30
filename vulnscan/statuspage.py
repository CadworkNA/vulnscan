"""HTML of the status page (served by status.py): plain strings, no JavaScript, every value escaped.

The renderers only see the typed view that status.Store builds from a run's result.json, never the raw file,
and a run that is not complete always says so in a banner.
"""
from __future__ import annotations

import time
from urllib.parse import quote, urlencode

from . import __version__
from .notify import _e, _short
from .report import PRIO, PRIO_COLORS, SEV_COLORS, SEVS, vuln_url
from .util import fmt_dur

COMPLETE, INCOMPLETE, FAILED = "complete", "incomplete", "failed"  # recorded in result.json
INTERRUPTED, UNREADABLE, RUNNING = "interrupted", "unreadable", "running"  # derived when reading
WITH_RESULTS = (COMPLETE, INCOMPLETE)
LABEL = {COMPLETE: "complete", INCOMPLETE: "INCOMPLETE", FAILED: "FAILED", INTERRUPTED: "no result",
         UNREADABLE: "unreadable", RUNNING: "running"}
EXIT_CODES = {0: "complete", 1: "findings at or above --fail-on", 2: "invalid configuration",
              3: "incomplete or failed", 4: "email could not be sent"}

CSS = """
:root{--ink:#111827;--muted:#6B7280;--line:#E5E7EB;--bg:#F3F4F6;--card:#FFFFFF;--head:#F9FAFB;--link:#1D4ED8;
--ok-bg:#ECFDF5;--ok-fg:#065F46;--ok-line:#A7F3D0;--bad-bg:#FEF2F2;--bad-fg:#991B1B;--bad-line:#FECACA;
--info-bg:#EFF6FF;--info-fg:#1E3A8A;--info-line:#BFDBFE}
@media (prefers-color-scheme:dark){:root{--ink:#E5E7EB;--muted:#9CA3AF;--line:#374151;--bg:#0B1220;--card:#111827;
--head:#1F2937;--link:#93C5FD;--ok-bg:#052E1F;--ok-fg:#A7F3D0;--ok-line:#065F46;--bad-bg:#3B0D0D;--bad-fg:#FECACA;
--bad-line:#7F1D1D;--info-bg:#0F1E3D;--info-fg:#BFDBFE;--info-line:#1E3A8A}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 'Segoe UI',Helvetica,Arial,sans-serif}
a{color:var(--link)}
header{background:#1E3A5F;color:#FFFFFF;padding:14px 24px;display:flex;gap:28px;align-items:baseline;flex-wrap:wrap}
header .brand{font-size:12px;font-weight:700;letter-spacing:1.2px;color:#93C5FD}
header nav a{color:#FFFFFF;text-decoration:none;font-weight:600;margin-right:18px}
header nav a:hover{text-decoration:underline}
main{max-width:1280px;margin:0 auto;padding:18px 24px 8px}
footer{max-width:1280px;margin:0 auto;padding:8px 24px 24px;color:var(--muted);font-size:12px}
section{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 20px;margin:0 0 16px}
h1{font-size:20px;margin:0 0 12px}
h2{font-size:16px;margin:0 0 10px}
h3{font-size:14px;margin:18px 0 8px}
.muted{color:var(--muted)}
.banner{border:1px solid;border-radius:6px;padding:10px 14px;margin:0 0 14px}
.banner ul{margin:6px 0 0;padding-left:20px}
.banner.ok{background:var(--ok-bg);color:var(--ok-fg);border-color:var(--ok-line)}
.banner.bad{background:var(--bad-bg);color:var(--bad-fg);border-color:var(--bad-line)}
.banner.info{background:var(--info-bg);color:var(--info-fg);border-color:var(--info-line)}
dl.facts{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:0}
dl.facts dt{color:var(--muted)}
dl.facts dd{margin:0;overflow-wrap:anywhere}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:14px 0}
.tile{border-radius:6px;padding:12px 6px;text-align:center;color:#FFFFFF}
.tile b{display:block;font-size:24px;line-height:28px}
.tile span{font-size:10px;font-weight:600;letter-spacing:.6px}
.t-total{background:#1E3A5F}.t-p1{background:#7F1D1D}.t-kev{background:#450A0A}.t-eol{background:#4B5563}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
th{background:var(--head);color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.5px;
text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th.num,td.num{text-align:right;white-space:nowrap}
td.zero{color:var(--muted)}
td.nowrap{white-space:nowrap}
td.path{font-family:Consolas,Menlo,monospace;font-size:12px}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-weight:700;font-size:12px;white-space:nowrap}
.kev{color:#B91C1C;font-weight:700}
.good{color:var(--ok-fg)}.warn{color:var(--bad-fg);font-weight:600}
.actions{display:flex;gap:10px;flex-wrap:wrap;margin:12px 0 0}
.button,button{display:inline-block;background:#1E3A5F;color:#FFFFFF;border:0;border-radius:6px;padding:7px 14px;
font:inherit;font-weight:600;text-decoration:none;cursor:pointer}
.button.alt{background:var(--head);color:var(--ink);border:1px solid var(--line)}
form.filters{display:flex;gap:12px;flex-wrap:wrap;align-items:end;margin:0 0 12px}
form.filters label{display:flex;flex-direction:column;gap:3px;font-size:12px;color:var(--muted)}
form.filters label.check{flex-direction:row;align-items:center;gap:6px;padding-bottom:7px}
select,input[type=search]{font:inherit;padding:5px 8px;border:1px solid var(--line);border-radius:6px;
background:var(--card);color:var(--ink)}
.pager{display:flex;gap:14px;align-items:center;margin:12px 0 0}
ul.plain{margin:0;padding-left:20px}
code{font-family:Consolas,Menlo,monospace;font-size:12px}
""" + "".join(f".sev-{name}{{background:{bg};color:{fg}}}\n" for name, (bg, fg) in SEV_COLORS.items()) \
    + "".join(f".prio-{name}{{background:{bg};color:{fg}}}\n" for name, (bg, fg) in PRIO_COLORS.items())


# --- building blocks ---------------------------------------------------------
def page(title: str, body: str, root: str, refresh: int = 0) -> str:
    """A whole document. root is the relative path to the site root ("./", "../"), so the page also works
    behind a reverse proxy that serves it under a path prefix."""
    meta = f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">{meta}'
            f'<title>vulnscan · {_e(title)}</title><link rel="stylesheet" href="{root}style.css"></head><body>'
            f'<header><span class="brand">VULNERABILITY SCAN</span><nav><a href="{root}">Status</a>'
            f'<a href="{root}findings">Findings</a><a href="{root}runs">Runs</a></nav></header>'
            f'<main>{body}</main><footer>vulnscan {_e(__version__)} · page generated '
            f'{_e(time.strftime("%Y-%m-%d %H:%M:%S %Z"))}</footer></body></html>')


def run_url(root: str, key: str, *more: str) -> str:
    return root + "/".join(["runs", quote(key, safe=""), *(quote(m, safe="") for m in more)])


def _num(n: int) -> str:
    return f'<td class="num{"" if n else " zero"}">{n:,}</td>'


def _count(n: int, cls: str) -> str:
    """Count cell with a coloured pill; zero is dimmed so real numbers stand out."""
    return f'<td class="num"><span class="pill {cls}">{n:,}</span></td>' if n else '<td class="num zero">0</td>'


def _table(headers: list, rows: list[str]) -> str:
    """headers: labels, or (label, "num") for right-aligned columns."""
    head = "".join(f'<th class="{_e(h[1])}">{_e(h[0])}</th>' if isinstance(h, tuple) else f"<th>{_e(h)}</th>"
                   for h in headers)
    return f'<div class="scroll"><table><tr>{head}</tr>{"".join(rows)}</table></div>'


def _facts(pairs: list[tuple[str, str]]) -> str:
    """pairs: (label, already escaped HTML value); empty values are left out."""
    return '<dl class="facts">' + "".join(f"<dt>{_e(k)}</dt><dd>{v}</dd>" for k, v in pairs if v) + "</dl>"


def _ago(seconds: float) -> str:
    seconds = max(0, int(seconds))
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = seconds // size
            return f"{n} {unit}{'s' if n != 1 else ''}"
    return "less than a minute"


def _exit(code) -> str:
    return "" if code is None else _e(f"{code} ({EXIT_CODES.get(code, 'unknown')})")


def banner(run: dict) -> str:
    st, v = run["status"], run["view"] or {}
    if st == COMPLETE:
        return ('<div class="banner ok">✔ Scan complete: every repository was scanned by every engine, with current '
                'data and passing self-tests.</div>')
    if st == INCOMPLETE:
        items = "".join(f"<li>{_e(p)}</li>" for p in v["problems"])
        return f'<div class="banner bad"><b>⚠ SCAN INCOMPLETE - this is NOT an all-clear.</b><ul>{items}</ul></div>'
    if st == FAILED:
        return f'<div class="banner bad"><b>✖ SCAN FAILED - no results.</b> {_e(v.get("error", ""))}</div>'
    if st == RUNNING:
        return '<div class="banner info">This scan is still running: there is no result yet.</div>'
    if st == INTERRUPTED:
        return ('<div class="banner bad"><b>No result was recorded for this run</b>: it was interrupted, or it is '
                'still running in another container. This is not an all-clear.</div>')
    return (f'<div class="banner bad"><b>The result of this run cannot be read</b> ({_e(run["why"])}). '
            'This is not an all-clear.</div>')


def _started(run: dict) -> str:
    return (run["view"] or {}).get("started") or run["when"]


# --- one run -----------------------------------------------------------------
def run_block(run: dict, files: dict, root: str) -> str:
    """Everything known about one run: status, numbers, coverage and its downloads."""
    v, st = run["view"] or {}, run["status"]
    out = [banner(run), _facts([
        ("Run", _e(run["run_id"])), ("Repositories", _e(", ".join(v.get("repo_names") or []) or run["selection"])),
        ("Started", _e(_started(run))), ("Finished", _e(v.get("finished", ""))),
        ("Duration", _e(v.get("duration", ""))), ("Exit code", _exit(v.get("exit_code"))),
        ("Command", f"<code>{_e(v['command'])}</code>" if v.get("command") else "")])]
    if st not in WITH_RESULTS:
        return "".join(out)

    note = " (incomplete scan)" if st == INCOMPLETE else ""
    actions = [f'<a class="button" href="{run_url(root, run["key"], "findings")}">All findings</a>']
    if files.get("report"):
        actions.append(f'<a class="button alt" href="{run_url(root, run["key"], "report")}">Download Excel report'
                       f'{note}</a>')
    actions += [f'<a class="button alt" href="{run_url(root, run["key"], "sbom", repo)}">SBOM {_e(repo)}{note}</a>'
                for repo in files.get("sboms") or []]
    out.append(f'<div class="actions">{"".join(actions)}</div>')

    sev = v["sev"]
    out.append('<div class="tiles">' + "".join(
        f'<div class="tile {cls}"><b>{n:,}</b><span>{label}</span></div>' for n, label, cls in (
            (v["total"], "FINDINGS", "t-total"), (v["p1"], "PRIORITY 1", "t-p1"),
            (v["kev"], "KNOWN EXPLOITED", "t-kev"), (sev["CRITICAL"], "CRITICAL", "sev-CRITICAL"),
            (sev["HIGH"], "HIGH", "sev-HIGH"), (v["eol"], "END-OF-LIFE", "t-eol"))) + "</div>")

    out.append("<h3>By repository</h3>" + _table(
        ["Repository", "Rev", ("Files", "num"), ("Critical", "num"), ("High", "num"), ("Medium", "num"),
         ("Low", "num"), ("KEV", "num"), "Status"],
        [f'<tr><td><b>{_e(r["name"])}</b></td><td class="muted">{_e(r["revision"])}</td>{_num(r["files"])}'
         + "".join(_count(r["sev"][k], f"sev-{k}") for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
         + (f'<td class="num kev">{r["kev"]:,}</td>' if r["kev"] else '<td class="num zero">0</td>')
         + ('<td class="good">complete</td>' if r["ok"] else '<td class="warn">incomplete</td>') + "</tr>"
         for r in v["repos"]]))

    if v["components"]:
        out.append("<h3>Highest-risk components</h3>" + _table(
            ["Component", "Version", ("Vulns", "num"), ("Critical", "num"), ("High", "num"), ("KEV", "num"),
             ("Files", "num")],
            [f'<tr><td><b>{_e(c["name"])}</b></td><td class="muted">{_e(c["version"])}</td>{_num(c["vulns"])}'
             f'{_count(c["critical"], "sev-CRITICAL")}{_count(c["high"], "sev-HIGH")}'
             + (f'<td class="num kev">{c["kev"]:,}</td>' if c["kev"] else '<td class="num zero">0</td>')
             + f'{_num(c["files"])}</tr>' for c in v["components"]]))

    if v["kev_list"]:
        out.append("<h3>Actively exploited (CISA KEV)</h3>" + _table(
            ["Vulnerability", "Component", "Title"],
            [f'<tr><td class="nowrap">{_vuln_link(k["id"], "kev")}</td><td>{_e(k["component"])} {_e(k["version"])}'
             f'</td><td class="muted">{_e(_short(k["title"], 160))}</td></tr>' for k in v["kev_list"]]))

    if v["upgrades"]:
        advised = v["advised"]
        out.append("<h3>Upgrade paths</h3>" + _table(
            ["Component", "Installed", "Upgrade to", "Step", ("Vulns", "num"), "Priority"]
            + (["Breaking (AI-assisted, verify)"] if advised else []),
            [f'<tr><td><b>{_e(u["component"])}</b></td><td class="muted">{_e(u["version"])}</td>'
             f'<td><b>{_e(u["target"] or u["label"])}</b></td>'
             f'<td class="{"warn" if u["step"] == "major" else ""}">{_e(u["step"])}</td>{_num(u["vulns"])}'
             f'<td>{_prio(u["priority"])}</td>'
             + (f'<td class="{"warn" if u["verdict"] == "likely" else ""}">{_e(u["verdict"] or "not analysed")}</td>'
                if advised else "") + "</tr>" for u in v["upgrades"]])
            + (f'<p class="muted">… and {v["upgrades_more"]:,} more on the Upgrades sheet of the report.</p>'
               if v["upgrades_more"] else ""))

    if v["eol_items"]:
        out.append("<h3>End-of-life components</h3>" + _table(
            ["Product", "Version", "End of life", ("Files", "num")],
            [f'<tr><td><b>{_e(i["product"])}</b></td><td>{_e(i["version"])}</td><td>{_e(i["eol_date"])}</td>'
             f'{_num(i["files"])}</tr>' for i in v["eol_items"]]))

    out.append("<h3>Coverage</h3>" + _coverage(v["coverage"]))
    out.append(_facts([("Tools", _e(" · ".join(f"{k} {val}" for k, val in v["tools"]))),
                       ("Databases", _e(" · ".join(f"{k}: {val}" for k, val in v["databases"])))]))
    return "".join(out)


def _coverage(coverage: list[dict]) -> str:
    rows, notes = [], []
    for c in coverage:
        if c["error"]:
            rows.append(f'<tr><td><b>{_e(c["repo"])}</b></td><td colspan="3" class="warn">not scanned: '
                        f'{_e(c["error"])}</td></tr>')
        for e in c["engines"]:
            ok = e["status"] == "ok"
            rows.append(f'<tr><td><b>{_e(c["repo"])}</b></td><td>{_e(e["name"])}</td>'
                        f'<td class="{"good" if ok else "warn"}">{_e(e["status"])}'
                        f'{" - " + _e(e["error"]) if e["error"] else ""}</td>'
                        f'<td class="muted">{_e(e["duration"])}</td></tr>')
        notes += [f'<li class="warn">{_e(c["repo"])}: <code>{_e(p)}</code> not extracted, its contents were NOT '
                  f'scanned ({_e(why)})</li>' for p, why in c["archive_failures"]]
        notes += [f'<li>{_e(c["repo"])}: <code>{_e(p)}</code> not extracted, accepted gap ({_e(reason)})</li>'
                  for p, _, reason in c["acknowledged"]]
        notes += [f'<li>{_e(c["repo"])}: <code>{_e(p)}</code> excluded, not scanned ({n:,} file(s): {_e(reason)})'
                  '</li>' for p, n, reason in c["excluded"]]
    return (_table(["Repository", "Engine", "Status", "Duration"], rows)
            + (f'<ul class="plain">{"".join(notes)}</ul>' if notes else ""))


def _vuln_link(vid: str, cls: str = "") -> str:
    url = vuln_url(vid)
    if not url:
        return f'<span class="{cls}">{_e(vid)}</span>'
    return f'<a class="{cls}" href="{_e(url)}" rel="noreferrer noopener">{_e(vid)}</a>'


def _prio(prio: str) -> str:
    return f'<span class="pill prio-{prio}">{prio}</span>' if prio in PRIO else _e(prio)


# --- pages -------------------------------------------------------------------
def overview(live: dict, last: dict | None, results: dict | None, files: dict, root: str) -> str:
    run = live["run"]
    nxt = live["next_run"]
    state = (f'<b>Scanning</b> since {_e(time.strftime("%H:%M", time.localtime(run["started"])))} '
             f'({_e(fmt_dur(live["now"] - run["started"]))}) · run {_e(run["run_id"])}' if run
             else "<b>Idle</b>, waiting for the next scheduled scan")
    facts = [("State", state)]
    if run:
        stages = "".join(f'<li>{_e(name)} <span class="muted">· {_e(fmt_dur(live["now"] - since))}</span></li>'
                         for name, since in run["stages"])
        facts.append(("Stage", f'<ul class="plain">{stages}</ul>' if stages else ""))
        if live["activity"]:
            when, tag, message = live["activity"]
            facts.append(("Latest", f'<span class="muted">{_e(time.strftime("%H:%M:%S", time.localtime(when)))} '
                                    f'[{_e(tag)}]</span> {_e(message)}'))
    if nxt:
        facts.append(("Next scan", f'{_e(nxt.strftime("%a %Y-%m-%d %H:%M"))} {_e(live["tz"])} '
                                   f'<span class="muted">(in {_e(_ago(nxt.timestamp() - live["now"]))})</span>'))
    facts += [("Schedule", f"<code>{_e(live['schedule'])}</code>" if live["schedule"] else ""),
              ("Repositories", _e(", ".join(live["selected"]))),
              ("Up since", f'{_e(time.strftime("%Y-%m-%d %H:%M", time.localtime(live["started"])))} '
                           f'<span class="muted">({_e(_ago(live["now"] - live["started"]))})</span>'),
              ("Version", _e(live["version"]))]
    body = [f"<section><h1>Scanner</h1>{_facts(facts)}</section>"]

    if last is None:
        body.append('<section><h1>Last scan</h1><div class="banner info">No scan has finished yet.</div></section>')
    else:
        age = f' <span class="muted">· started {_e(_ago(live["now"] - last["epoch"]))} ago</span>' \
            if last["epoch"] else ""
        older = ""
        if last["status"] not in WITH_RESULTS and results is not None:
            older = (f'<p>Latest run with results: <a href="{run_url(root, results["key"])}">'
                     f'{_e(_started(results))}</a> ({_e(LABEL[results["status"]])}). It is older than the run above '
                     'and does not replace it.</p>')
        body.append(f'<section><h1>Last scan{age}</h1>{run_block(last, files, root)}{older}</section>')
    return page("status", "".join(body), root, refresh=15 if run else 60)


def run_page(run: dict, files: dict, root: str) -> str:
    return page(f"run {run['run_id']}", f'<section><h1>Scan {_e(_started(run))}</h1>{run_block(run, files, root)}'
                                        '</section>', root)


def runs_page(runs: list[dict], root: str) -> str:
    rows = []
    for r in runs:
        v, st = r["view"] or {}, r["status"]
        cls = "good" if st == COMPLETE else "muted" if st == RUNNING else "warn"
        numbers = ("".join([_num(v["total"]), _count(v["p1"], "prio-P1"),
                            f'<td class="num kev">{v["kev"]:,}</td>' if v["kev"] else '<td class="num zero">0</td>',
                            _count(v["sev"]["CRITICAL"], "sev-CRITICAL"), _count(v["sev"]["HIGH"], "sev-HIGH")])
                   if st in WITH_RESULTS else '<td class="num zero" colspan="5">no results</td>')
        rows.append(f'<tr><td class="nowrap"><a href="{run_url(root, r["key"])}">{_e(_started(r))}</a></td>'
                    f'<td>{_e(r["selection"])}</td><td class="{cls}">{_e(LABEL[st])}</td>'
                    f'<td class="muted">{_e("" if v.get("exit_code") is None else v["exit_code"])}</td>{numbers}'
                    f'<td class="muted">{_e(v.get("duration", ""))}</td></tr>')
    table = _table(["Started", "Repositories", "Status", "Exit", ("Findings", "num"), ("P1", "num"), ("KEV", "num"),
                    ("Critical", "num"), ("High", "num"), "Duration"], rows) if rows \
        else '<div class="banner info">No scan has run yet.</div>'
    return page("runs", f"<section><h1>Runs</h1>{table}</section>", root)


def _select(name: str, label: str, options: list[str], current: str) -> str:
    opts = '<option value="">all</option>' + "".join(
        f'<option value="{_e(o)}"{" selected" if o == current else ""}>{_e(o)}</option>' for o in options)
    return f'<label>{_e(label)}<select name="{name}">{opts}</select></label>'


def findings_page(run: dict | None, root: str, *, why: str = "", rows: list[dict] = (), matching: int = 0,
                  total: int = 0, flt: dict | None = None, page_no: int = 1, pages: int = 1, repos: list[str] = (),
                  page_size: int = 100) -> str:
    """The findings of one run. why: the reason there is no table (no results, or findings.json unreadable)."""
    if run is None:
        return page("findings", '<section><h1>Findings</h1><div class="banner info">No scan has finished yet.</div>'
                                '</section>', root)
    head = (f'<h1>Findings <span class="muted">· scan <a href="{run_url(root, run["key"])}">{_e(_started(run))}</a>'
            f'</span></h1>{banner(run)}')
    if why:
        return page("findings", f'<section>{head}<div class="banner bad"><b>No findings can be shown</b>: {_e(why)}. '
                                'This is not an all-clear.</div></section>', root)
    flt = flt or {}
    form = ('<form method="get" class="filters">'
            + _select("repo", "Repository", list(repos), flt.get("repo", ""))
            + _select("severity", "Severity", SEVS, flt.get("severity", ""))
            + _select("priority", "Priority", PRIO, flt.get("priority", ""))
            + f'<label>Search<input type="search" name="q" maxlength="100" value="{_e(flt.get("q", ""))}" '
              'placeholder="component, id or file"></label>'
            + f'<label class="check"><input type="checkbox" name="kev" value="1"{" checked" if flt.get("kev") else ""}>'
              'known exploited only</label><button type="submit">Filter</button>'
              '<a class="button alt" href="?">Reset</a></form>')
    if not total:
        empty = ("No findings were recorded, but the scan is incomplete: this is not an all-clear."
                 if run["status"] != COMPLETE else "No known vulnerabilities were found.")
        return page("findings", f"<section>{head}<p>{_e(empty)}</p></section>", root)
    first = (page_no - 1) * page_size
    count = (f"Showing {first + 1:,}–{first + len(rows):,} of {matching:,} matching findings ({total:,} in total), "
             "one row per repository, file and vulnerability." if rows else "No findings match the filter.")
    table = _table(
        ["Priority", "Severity", ("CVSS", "num"), "Vulnerability", "Component", "Version", "Fixed in", "KEV",
         ("EPSS", "num"), "Repository", "File"],
        [f'<tr><td>{_prio(r["priority"])}</td><td><span class="pill sev-{r["severity"]}">{r["severity"]}</span></td>'
         f'<td class="num">{"" if r["cvss"] is None else f"{r['cvss']:.1f}"}</td>'
         f'<td class="nowrap" title="{_e(r["title"])}">{_vuln_link(r["vuln_id"])}</td><td><b>{_e(r["component"])}</b>'
         f'</td><td>{_e(r["version"])}</td><td>{_e(r["fixed"])}</td>'
         f'<td>{"<span class=kev>YES</span>" if r["kev"] else ""}</td>'
         f'<td class="num">{"" if r["epss"] is None else f"{r['epss']:.1%}"}</td><td>{_e(r["repo"])}</td>'
         f'<td class="path">{_e(r["path"])}</td></tr>' for r in rows]) if rows else ""

    def link(n: int, label: str) -> str:
        query = {k: val for k, val in flt.items() if val and k != "kev"} | ({"kev": "1"} if flt.get("kev") else {})
        return f'<a class="button alt" href="?{_e(urlencode(query | {"page": n}))}">{label}</a>'

    pager = ('<div class="pager">' + (link(page_no - 1, "← Previous") if page_no > 1 else "")
             + f'<span class="muted">page {page_no:,} of {pages:,}</span>'
             + (link(page_no + 1, "Next →") if page_no < pages else "") + "</div>") if pages > 1 else ""
    return page("findings", f'<section>{head}{form}<p class="muted">{_e(count)}</p>{table}{pager}</section>', root)
