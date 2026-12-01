"""Collect and analyse every browser profile on a machine in one run.

Used by `revenant collect`, and by the USB launchers, which run it on a suspect computer
with every output (evidence copies, temp files, reports) written to the USB drive.
"""

import getpass
import hashlib
import html
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import time

from . import TOOL_NAME, __version__
from .acquire import AcquisitionError, acquire
from .correlate import analyze
from .discover import discover, is_admin, problem_hint, system
from .report import write_report
from .timeutil import fmt, iso, now_utc

E = html.escape


def _slug(text):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_") or "x"


def tool_fingerprint():
    """SHA-256 over the tool's own source files, so the report can prove which build ran."""
    h = hashlib.sha256()
    base = os.path.dirname(os.path.abspath(__file__))
    try:
        names = sorted(n for n in os.listdir(base) if n.endswith(".py"))
        for n in names:
            with open(os.path.join(base, n), "rb") as f:
                h.update(n.encode() + b"\0" + f.read())
        return h.hexdigest()
    except OSError:
        return "unavailable"


class Logger:
    """Prints and keeps a copy of every line for collection_log.txt."""

    def __init__(self):
        self.lines = []

    def __call__(self, *parts):
        line = " ".join(str(p) for p in parts)
        stamp = time.strftime("%H:%M:%S")
        self.lines.append(f"[{stamp}] {line}")
        try:
            print(line, flush=True)
        except UnicodeEncodeError:
            print(line.encode("ascii", "replace").decode(), flush=True)


def _ask(prompt, default):
    if not sys.stdin or not sys.stdin.isatty():
        return default
    try:
        value = input(f"{prompt} [{default}]: ").strip()
    except EOFError:
        return default
    return value or default


def print_profiles(found, log=print):
    log(f"{'BROWSER':15s} {'USER':12s} {'PROFILE':12s} {'NAME':16s} {'HISTORY LAST WRITTEN':24s} NOTE")
    for p in found:
        if p["status"] != "ok":
            log(f"{p['browser']:15s} {p['user'][:12]:12s} {'-':12s} {'':16s} {'':24s} ACCESS DENIED: {p['path']}")
            continue
        when = fmt(p["history_modified"]) if p["history_modified"] else ""
        notes = []
        if p["last_used"]:
            notes.append("last used")
        if p["running"]:
            notes.append("browser running")
        if not p["cache_dir"]:
            notes.append("no cache")
        log(f"{p['browser']:15s} {p['user'][:12]:12s} {p['folder'][:12]:12s} {p['display'][:16]:16s} "
            f"{when:24s} {', '.join(notes)}")


def collect(case_dir=None, out_dir="cases", case_id=None, examiner=None, notes="",
            extra_dirs=(), browsers=None, current_user_only=False, acquire_only=False,
            usb=False):
    log = Logger()
    host = platform.node() or "unknown-host"
    started = now_utc()
    if not case_dir:
        case_dir = os.path.join(out_dir, f"{_slug(host)}_{time.strftime('%Y%m%d_%H%M%S')}")
    case_dir = os.path.abspath(case_dir)
    if os.path.exists(case_dir) and os.listdir(case_dir):
        sys.exit(f"{case_dir} already exists and is not empty. Choose a new case folder.")

    if usb:
        log("Running from removable media. All output is written to:")
        log(f"  {case_dir}")
        log("Nothing is written to this computer's own disk.\n")
    case_id = case_id or _ask("Case ID", f"CASE-{time.strftime('%Y%m%d-%H%M')}")
    examiner = examiner or _ask("Examiner name", getpass.getuser())

    os.makedirs(case_dir, exist_ok=True)
    # keep every temporary file inside the case folder (i.e. on the USB drive)
    tmp = os.path.join(case_dir, "_tmp")
    os.makedirs(tmp, exist_ok=True)
    old_tempdir = tempfile.tempdir
    tempfile.tempdir = tmp

    admin = is_admin()
    log(f"Host: {host}   OS: {platform.system()} {platform.release()}   "
        f"User: {getpass.getuser()}   Administrator/root: {'yes' if admin else 'no'}")
    log("Searching for browser profiles ...\n")
    found = discover(extra_dirs, browsers, current_user_only)
    print_profiles(found, log)
    targets = [p for p in found if p["status"] == "ok"]
    denied = [p for p in found if p["status"] != "ok"]
    if denied:
        log("\n" + problem_hint())
    if any(p["running"] for p in targets):
        log("\nWARNING: a browser is running. Close it for a clean acquisition if possible; "
            "files that are open may change or be locked while copying.")
    if not targets:
        log("\nNo readable browser profiles were found.")

    results = []
    for i, p in enumerate(targets, 1):
        label = f"{p['browser']} / {p['user']} / {p['folder']}"
        base = os.path.join(case_dir, "profiles", _slug(f"{p['browser']}_{p['user']}_{p['folder']}"))
        sub, n = base, 2
        while os.path.exists(sub):   # same profile name in another browser data folder
            sub, n = f"{base}_{n}", n + 1
        log(f"\n[{i}/{len(targets)}] {label}")
        log(f"  source: {p['path']}")
        rec = {"browser": p["browser"], "user": p["user"], "folder": p["folder"],
               "display": p["display"], "path": p["path"], "last_used": p["last_used"],
               "history_modified": iso(p["history_modified"]), "running": p["running"],
               "case_dir": os.path.relpath(sub, case_dir).replace(os.sep, "/"), "status": "ok"}
        try:
            extra = {"user_account": p["user"], "profile_name": p["display"],
                     "profile_folder": p["folder"], "browser": p["browser"],
                     "collection_case_dir": case_dir}
            case = acquire(p["path"], sub, case_id, examiner, notes, cache_dir=p["cache_dir"],
                           log=lambda *a: log("  " + " ".join(str(x) for x in a)), extra=extra)
            rec.update(files=case["file_count"], verified=case["files_verified"],
                       failed=case.get("files_failed", 0))
            if not acquire_only:
                findings = analyze(os.path.join(sub, "evidence"), log=lambda *a: None)
                write_report(case, findings, os.path.join(sub, "report"))
                deleted = [u for u in findings["urls"] if u["status"] == "Deleted"]
                visits = findings["live"]["visits"]
                rec.update(
                    live_urls=sum(1 for u in findings["urls"] if u["status"] == "Live"),
                    deleted=len(deleted),
                    high=sum(1 for u in deleted if u["confidence"] == "High"),
                    medium=sum(1 for u in deleted if u["confidence"] == "Medium"),
                    low=sum(1 for u in deleted if u["confidence"] == "Low"),
                    last_visit=iso(max((v["time"] for v in visits if v.get("time")), default=None)),
                    cache_entries=findings["cache"]["entries"],
                    cache_format=findings["cache"].get("format"),
                    report=rec["case_dir"] + "/report/report.html")
                log(f"  {rec['deleted']} deleted URLs recovered ({rec['high']} high, "
                    f"{rec['medium']} medium, {rec['low']} low); {rec['live_urls']} live URLs")
        except AcquisitionError as e:
            rec["status"] = f"failed: {e}"
            log(f"  FAILED: {e}")
        except Exception as e:  # keep going with the other profiles
            rec["status"] = f"error: {e.__class__.__name__}: {e}"
            log(f"  ERROR: {e.__class__.__name__}: {e}")
        results.append(rec)

    tempfile.tempdir = old_tempdir
    shutil.rmtree(tmp, ignore_errors=True)
    finished = now_utc()
    summary = {
        "tool": f"{TOOL_NAME} {__version__}", "tool_sha256": tool_fingerprint(),
        "case_id": case_id, "examiner": examiner, "notes": notes,
        "host": host, "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "os_user": getpass.getuser(), "administrator": admin, "run_from_usb": usb,
        "started_utc": iso(started), "finished_utc": iso(finished),
        "profiles": results,
        "not_accessible": [{"browser": p["browser"], "user": p["user"], "path": p["path"]} for p in denied],
    }
    with open(os.path.join(case_dir, "collection.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    good = sum(1 for r in results if r["status"] == "ok")
    log(f"\nDone. {good} of {len(results)} profile(s) collected successfully.")
    index = write_summary(summary, case_dir)
    log(f"Summary page: {index}")
    if usb:
        log("Open the summary on your forensic workstation, not on this computer "
            "(opening it here would add new browser history).")
    with open(os.path.join(case_dir, "collection_log.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(log.lines) + "\n")
    return summary


SUMMARY_CSS = """
:root{--ink:#1d2433;--muted:#5d6678;--line:#e3e6ec;--bg:#f6f7f9;--del:#b42318}
*{box-sizing:border-box} body{margin:0;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg)}
header{background:#141a26;color:#fff;padding:28px 40px} header h1{margin:0;font-size:22px}
header .tag{color:#c9a3a3;text-transform:uppercase;font-size:11px;letter-spacing:2px}
header .meta{display:flex;flex-wrap:wrap;gap:6px 28px;margin-top:14px;color:#b9c0cc;font-size:13px} header .meta b{color:#fff}
main{max-width:1240px;margin:0 auto;padding:28px 40px 60px}
h2{font-size:17px;margin:32px 0 10px;padding-bottom:6px;border-bottom:2px solid var(--line)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.card{background:#fff;border:1px solid var(--line);border-radius:8px;padding:14px 16px}
.card .n{font-size:28px;font-weight:700} .card .l{color:var(--muted);font-size:12px} .card.del .n{color:var(--del)}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);font-size:13px}
th{text-align:left;background:#eef0f4;padding:8px 10px;font-size:12px} td{padding:8px 10px;border-top:1px solid var(--line);vertical-align:top}
td.n{text-align:right} .del{color:var(--del);font-weight:700} .sub{color:var(--muted);font-size:12px}
.tag2{display:inline-block;font-size:11px;padding:1px 6px;border-radius:4px;background:#eff8ff;color:#175cd3;margin-left:4px}
.warn{color:#b54708} a{color:#1849a9} .hash{font-family:ui-monospace,Menlo,monospace;font-size:11px;word-break:break-all}
"""


def write_summary(s, case_dir):
    rows = []
    for p in s["profiles"]:
        tags = ""
        if p.get("last_used"):
            tags += '<span class="tag2">last used</span>'
        if p.get("running"):
            tags += '<span class="tag2" style="background:#fffaeb;color:#b54708">browser was running</span>'
        name = f'<div class="sub">{E(p["display"])}</div>' if p.get("display") else ""
        name += f'<div class="sub hash" title="{E(p["path"])}">{E(_tail(p["path"]))}</div>'
        if p["status"] != "ok":
            rows.append(f'<tr><td>{E(p["browser"])}</td><td>{E(p["user"])}</td><td>{E(p["folder"])}{name}</td>'
                        f'<td colspan="6" class="warn">{E(p["status"])}</td></tr>')
            continue
        link = (f'<a href="{E(p["report"])}">Open report</a>' if p.get("report")
                else '<span class="sub">acquired only</span>')
        last = fmt_iso(p.get("last_visit")) or fmt_iso(p.get("history_modified"))
        deleted = p.get("deleted")
        del_cell = (f'<span class="del">{deleted}</span><div class="sub">{p["high"]} high / '
                    f'{p["medium"]} med / {p["low"]} low</div>') if deleted is not None else ""
        rows.append(
            f'<tr><td>{E(p["browser"])}</td><td>{E(p["user"])}</td><td>{E(p["folder"])}{tags}{name}</td>'
            f'<td class="nowrap">{E(last)}</td><td class="n">{p.get("live_urls", "")}</td>'
            f'<td class="n">{del_cell}</td>'
            f'<td class="n">{p.get("cache_entries", "")}<div class="sub">{E(str(p.get("cache_format") or ""))}</div></td>'
            f'<td class="n">{p.get("files", "")}<div class="sub">{p.get("verified", "")} verified'
            f'{", " + str(p["failed"]) + " failed" if p.get("failed") else ""}</div></td>'
            f'<td>{link}</td></tr>')
    denied = "".join(f'<li>{E(d["browser"])} ({E(d["user"])}): <span class="hash">{E(d["path"])}</span></li>'
                     for d in s["not_accessible"])
    denied_html = (f'<h2>Not accessible</h2><p class="warn">{E(problem_hint())}</p><ul>{denied}</ul>'
                   if denied else "")
    ok = [p for p in s["profiles"] if p["status"] == "ok"]
    total_deleted = sum(p.get("deleted") or 0 for p in ok)
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Revenant collection - {E(s["case_id"])} - {E(s["host"])}</title><style>{SUMMARY_CSS}</style></head><body>
<header><div class="tag">Digital forensic collection &middot; browser history</div>
<h1>{E(s["tool"])} &mdash; Case {E(s["case_id"])}</h1>
<div class="meta"><span>Computer <b>{E(s["host"])}</b></span><span>OS <b>{E(s["os"])}</b></span>
<span>Examiner <b>{E(s["examiner"])}</b></span><span>Run as <b>{E(s["os_user"])}{" (admin)" if s["administrator"] else ""}</b></span>
<span>Started <b>{E(fmt_iso(s["started_utc"]))}</b></span><span>Finished <b>{E(fmt_iso(s["finished_utc"]))}</b></span>
<span>Source <b>{"USB drive (live acquisition)" if s["run_from_usb"] else "local"}</b></span></div></header>
<main>
<div class="cards">
<div class="card"><div class="n">{len(ok)}</div><div class="l">Profiles collected</div></div>
<div class="card"><div class="n">{len({p["browser"] for p in ok})}</div><div class="l">Browsers</div></div>
<div class="card"><div class="n">{len({p["user"] for p in ok})}</div><div class="l">User accounts</div></div>
<div class="card del"><div class="n">{total_deleted}</div><div class="l">Deleted URLs recovered (all profiles)</div></div>
<div class="card"><div class="n">{len(s["not_accessible"])}</div><div class="l">Locations not accessible</div></div>
</div>
<h2>Profiles</h2>
<table><tr><th>Browser</th><th>User</th><th>Profile</th><th>Last activity</th><th>Live URLs</th>
<th>Deleted recovered</th><th>Cache entries</th><th>Evidence files</th><th>Report</th></tr>
{"".join(rows) or '<tr><td colspan="9">No profiles collected</td></tr>'}</table>
{denied_html}
<h2>Integrity</h2>
<p>Each profile folder holds its own <code>case.json</code> (SHA-256 of every file, before and after
copying) and <code>chain_of_custody.txt</code>. This run is logged in <code>collection_log.txt</code>
and <code>collection.json</code>.</p>
<p class="sub">Tool build SHA-256: <span class="hash">{E(s["tool_sha256"])}</span></p>
</main></body></html>"""
    path = os.path.join(case_dir, "index.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)
    return path


def _tail(path, parts=3):
    bits = path.replace("\\", "/").rstrip("/").split("/")
    return ("…/" if len(bits) > parts else "") + "/".join(bits[-parts:])


def fmt_iso(value):
    from datetime import datetime
    try:
        return fmt(datetime.fromisoformat(value)) if value else ""
    except (TypeError, ValueError):
        return value or ""
