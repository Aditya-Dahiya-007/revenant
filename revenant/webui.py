"""A simple local graphical interface for Revenant.

`revenant ui` starts a small web server bound to localhost and opens it in a browser. The page
lets the examiner:
  * scan this computer for browser profiles (Chrome, Brave, Edge, Chromium),
  * pick one profile and choose what to recover (deleted history always; disk cache optional),
  * watch a progress bar with a live file count and elapsed time,
  * search and browse everything that was recovered,
  * open the full forensic HTML report.

Nothing leaves the machine: the server listens only on 127.0.0.1 and every recovered case is
written straight to the output folder (the USB drive when launched from one). No background
copy or staging folder is used.
"""

import json
import mimetypes
import os
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import TOOL_NAME, __version__
from . import cdr_bridge
from .acquire import AcquisitionError, acquire
from .casefile import CaseFileError, extract_pdf_text, extract_terms, match_terms
from .correlate import analyze
from .discover import discover
from .extract import extract_cached_files
from .report import write_report
from .timeutil import fmt

# ---------------------------------------------------------------------------
# Job state
# ---------------------------------------------------------------------------

_JOBS = {}
_LOCK = threading.Lock()
_SEQ = [0]


def _slug(text):
    import re
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_") or "case"


class Job:
    def __init__(self, label, case_dir, include_cache):
        with _LOCK:
            _SEQ[0] += 1
            self.id = _SEQ[0]
        self.label = label
        self.case_dir = case_dir
        self.include_cache = include_cache
        self.phase = "starting"   # starting | copying | analyzing | done | error
        self.done = 0
        self.total = 0
        self.bytes = 0
        self.started = time.monotonic()
        self.finished = None
        self.error = None
        self.case = None
        self.rows = []
        self.summary = {}
        self.case_pdf_name = None
        self.case_text = None
        self.case_matches = None
        self.files = None            # extracted recovered files (list), None until extracted
        self.files_dir = None

    def elapsed(self):
        return (self.finished or time.monotonic()) - self.started

    def status(self):
        return {
            "id": self.id, "label": self.label, "phase": self.phase,
            "done": self.done, "total": self.total, "bytes": self.bytes,
            "elapsed": round(self.elapsed(), 1), "error": self.error,
            "include_cache": self.include_cache, "summary": self.summary,
            "case_dir": self.case_dir,
        }


def _row(u):
    return {
        "status": u["status"],
        "confidence": u["confidence"] or "",
        "url": u["url"],
        "title": u.get("title") or "",
        "last_seen": fmt(u["last_seen"]) if u.get("last_seen") else "",
        "sources": ", ".join(u.get("sources") or []),
    }


def _summary(case, findings):
    urls = findings["urls"]
    deleted = [u for u in urls if u["status"] == "Deleted"]
    return {
        "live": sum(1 for u in urls if u["status"] == "Live"),
        "deleted": len(deleted),
        "high": sum(1 for u in deleted if u["confidence"] == "High"),
        "medium": sum(1 for u in deleted if u["confidence"] == "Medium"),
        "low": sum(1 for u in deleted if u["confidence"] == "Low"),
        "cache_entries": findings["cache"].get("entries", 0),
        "cache_format": findings["cache"].get("format") or "",
        "files": case.get("file_count", 0),
        "verified": case.get("files_verified", 0),
        "searches": len(findings.get("searches") or []),
    }


def _run_job(job, profile_path, cache_dir, case_id, examiner):
    try:
        job.phase = "copying"

        def prog(done, total, nbytes):
            job.done, job.total, job.bytes = done, total, nbytes

        case = acquire(profile_path, job.case_dir, case_id, examiner, "",
                       cache_dir=cache_dir, include_cache=job.include_cache,
                       progress=prog, log=lambda *a: None)
        job.case = case
        job.phase = "analyzing"
        findings = analyze(os.path.join(job.case_dir, "evidence"), log=lambda *a: None)
        job.rows = [_row(u) for u in findings["urls"]]
        job.summary = _summary(case, findings)
        job._findings = findings
        job.phase = "done"
    except AcquisitionError as e:
        job.phase, job.error = "error", str(e)
    except Exception as e:                       # keep the server alive
        job.phase, job.error = "error", f"{e.__class__.__name__}: {e}"
    finally:
        job.finished = time.monotonic()


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):            # silence the default access log
        pass

    # -- helpers ----------------------------------------------------------
    def _json(self, obj, code=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _bytes(self, data, ctype):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except ValueError:
            return {}

    @property
    def app(self):
        return self.server.app

    # -- GET --------------------------------------------------------------
    def do_GET(self):
        u = urlparse(self.path)
        path, qs = u.path, parse_qs(u.query)
        if path == "/" or path == "/index.html":
            return self._bytes(PAGE.encode("utf-8"), "text/html; charset=utf-8")
        if path == "/api/config":
            return self._json({"out_dir": self.app["out_dir"], "usb": self.app["usb"],
                               "tool": f"{TOOL_NAME} {__version__}",
                               "cdr": cdr_bridge.available()})
        if path == "/api/profiles":
            return self._profiles()
        if path == "/api/job":
            return self._job(qs)
        if path == "/api/results":
            return self._results(qs)
        if path.startswith("/case/"):
            return self._case_file(path, qs)
        self._json({"error": "not found"}, 404)

    # -- POST -------------------------------------------------------------
    def do_POST(self):
        u = urlparse(self.path)
        if u.path == "/api/recover":
            return self._recover()
        if u.path == "/api/casefile":
            return self._casefile(parse_qs(u.query))
        if u.path == "/api/casematch":
            return self._casematch(parse_qs(u.query))
        if u.path == "/api/extractfiles":
            return self._extractfiles(parse_qs(u.query))
        if u.path == "/api/openfile":
            return self._openfile(parse_qs(u.query))
        if u.path == "/api/report":
            return self._report(parse_qs(u.query))
        if u.path == "/api/quit":
            self._json({"ok": True})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        self._json({"error": "not found"}, 404)

    # -- endpoints --------------------------------------------------------
    def _profiles(self):
        try:
            found = discover(current_user_only=not self.app["all_users"])
        except Exception as e:
            return self._json({"error": f"{e.__class__.__name__}: {e}"}, 500)
        self.app["profiles"] = found
        out = []
        for i, p in enumerate(found):
            out.append({
                "index": i, "browser": p["browser"], "user": p["user"],
                "folder": p.get("folder", ""), "display": p.get("display", ""),
                "path": p["path"], "status": p["status"],
                "last_used": bool(p.get("last_used")),
                "running": bool(p.get("running")),
                "has_cache": bool(p.get("cache_dir")),
                "history_modified": fmt(p["history_modified"]) if p.get("history_modified") else "",
            })
        self._json({"profiles": out})

    def _recover(self):
        b = self._body()
        try:
            idx = int(b.get("index"))
        except (TypeError, ValueError):
            return self._json({"error": "no profile selected"}, 400)
        found = self.app.get("profiles") or []
        if idx < 0 or idx >= len(found):
            return self._json({"error": "unknown profile; scan again"}, 400)
        p = found[idx]
        if p["status"] != "ok":
            return self._json({"error": "that profile is not accessible"}, 400)
        include_cache = bool(b.get("include_cache"))
        case_id = (b.get("case_id") or "").strip() or time.strftime("CASE-%Y%m%d-%H%M")
        examiner = (b.get("examiner") or "").strip() or "examiner"
        label = f"{p['browser']} / {p['user']} / {p.get('folder', '')}"
        name = _slug(f"{p['browser']}_{p['user']}_{p.get('folder', '')}") + time.strftime("_%Y%m%d_%H%M%S")
        base = os.path.join(self.app["out_dir"], name)
        case_dir, k = base, 2
        while os.path.exists(case_dir):      # don't collide if two runs land in the same second
            case_dir, k = f"{base}_{k}", k + 1
        job = Job(label, case_dir, include_cache)
        _JOBS[job.id] = job
        cache_dir = p.get("cache_dir") if include_cache else None
        threading.Thread(target=_run_job, args=(job, p["path"], cache_dir, case_id, examiner),
                         daemon=True).start()
        self._json({"job": job.id})

    def _job(self, qs):
        job = _JOBS.get(int(qs.get("id", [0])[0] or 0))
        if not job:
            return self._json({"error": "no such job"}, 404)
        self._json(job.status())

    def _results(self, qs):
        job = _JOBS.get(int(qs.get("id", [0])[0] or 0))
        if not job:
            return self._json({"error": "no such job"}, 404)
        self._json({"rows": job.rows, "summary": job.summary})

    def _casefile(self, qs):
        job = _JOBS.get(int(qs.get("id", [0])[0] or 0))
        if not job or job.phase != "done":
            return self._json({"error": "recover a profile first, then upload the case file"}, 400)
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0:
            return self._json({"error": "no file received"}, 400)
        if n > 40 * 1024 * 1024:
            return self._json({"error": "that PDF is larger than 40 MB"}, 400)
        data = self.rfile.read(n)
        name = _slug(os.path.basename(self.headers.get("X-Filename") or "case.pdf")) or "case.pdf"
        if not name.lower().endswith(".pdf"):
            name += ".pdf"
        folder = os.path.join(job.case_dir, "casefile")
        os.makedirs(folder, exist_ok=True)
        dest = os.path.join(folder, name)
        with open(dest, "wb") as f:
            f.write(data)
        try:
            text = extract_pdf_text(dest)
        except CaseFileError as e:
            return self._json({"error": str(e)}, 400)
        except Exception as e:
            return self._json({"error": f"{e.__class__.__name__}: {e}"}, 500)
        job.case_pdf_name = name
        job.case_text = text
        terms = extract_terms(text)
        self._json({"name": name, "chars": len(text), "terms": terms,
                    "excerpt": text[:1500]})

    def _casematch(self, qs):
        job = _JOBS.get(int(qs.get("id", [0])[0] or 0))
        if not job or job.phase != "done":
            return self._json({"error": "no completed recovery to match against"}, 400)
        b = self._body()
        terms = b.get("terms") or []
        terms = [{"term": (t.get("term") or "").strip(), "kind": t.get("kind", "keyword")}
                 for t in terms if (t.get("term") or "").strip()]
        if not terms:
            return self._json({"error": "no terms to search for"}, 400)
        searches = (getattr(job, "_findings", {}) or {}).get("searches") or []
        matches = match_terms(terms, job.rows, searches)
        job.case_matches = matches
        met = sum(1 for m in matches if m["met"])
        total_hits = sum(m["count"] for m in matches)
        self._json({"matches": matches,
                    "summary": {"terms": len(matches), "met": met,
                                "unmet": len(matches) - met, "hits": total_hits}})

    def _extractfiles(self, qs):
        job = _JOBS.get(int(qs.get("id", [0])[0] or 0))
        if not job or job.phase != "done":
            return self._json({"error": "recover a profile first"}, 400)
        if not job.include_cache:
            return self._json({"error": "No disk cache was recovered. Run the recovery again "
                                        "with ‘Disk cache’ ticked to pull out files."}, 400)
        if job.files is None:
            out_dir = os.path.join(job.case_dir, "recovered_files")
            try:
                job.files = extract_cached_files(os.path.join(job.case_dir, "evidence"), out_dir,
                                                 log=lambda *a: None)
            except Exception as e:
                return self._json({"error": f"{e.__class__.__name__}: {e}"}, 500)
            job.files_dir = out_dir
            for f in job.files:
                f["cdr_supported"] = cdr_bridge.supported(os.path.splitext(f["name"])[1])
        self._json({"files": job.files, "cdr": cdr_bridge.available(),
                    "count": len(job.files)})

    def _openfile(self, qs):
        job = _JOBS.get(int(qs.get("id", [0])[0] or 0))
        if not job or job.files is None:
            return self._json({"error": "extract the recovered files first"}, 400)
        name = os.path.basename((self._body().get("name") or "").strip())
        src = os.path.join(job.files_dir, name)
        if not name or not os.path.isfile(src):
            return self._json({"error": "no such file"}, 400)
        if not cdr_bridge.available():
            return self._json({"ok": False,
                               "error": "CDR_Tech is not available, so files cannot be opened safely."})
        dest = os.path.join(job.case_dir, "opened", name)
        res = cdr_bridge.sanitize(src, dest)
        if not res.get("ok"):
            return self._json({"ok": False, "unsupported": res.get("unsupported", False),
                               "error": res.get("error"), "threats": res.get("threats", [])})
        if res.get("blocked"):
            return self._json({"ok": True, "blocked": True, "status": "blocked",
                               "threats": res.get("threats", []), "error": res.get("error")})
        rel = os.path.relpath(dest, job.case_dir).replace(os.sep, "/")
        self._json({"ok": True, "blocked": False, "status": res.get("status"),
                    "threats": res.get("threats", []), "clean_url": f"/case/{job.id}/{rel}"})

    def _report(self, qs):
        job = _JOBS.get(int(qs.get("id", [0])[0] or 0))
        if not job or not job.case or not getattr(job, "_findings", None):
            return self._json({"error": "nothing to report yet"}, 400)
        try:
            case_match = None
            if job.case_matches is not None:
                case_match = {"pdf_name": job.case_pdf_name, "matches": job.case_matches}
            path = write_report(job.case, job._findings, os.path.join(job.case_dir, "report"),
                                case_match=case_match)
        except Exception as e:
            return self._json({"error": f"{e.__class__.__name__}: {e}"}, 500)
        rel = os.path.relpath(path, job.case_dir).replace(os.sep, "/")
        self._json({"path": path, "url": f"/case/{job.id}/{rel}"})

    def _case_file(self, path, qs=None):
        parts = path.split("/", 3)          # ['', 'case', '<id>', '<rel>']
        if len(parts) < 4:
            return self._json({"error": "not found"}, 404)
        job = _JOBS.get(int(parts[2]) if parts[2].isdigit() else 0)
        if not job:
            return self._json({"error": "not found"}, 404)
        base = os.path.realpath(job.case_dir)
        target = os.path.realpath(os.path.join(base, parts[3]))
        if not target.startswith(base + os.sep) or not os.path.isfile(target):
            return self._json({"error": "not found"}, 404)
        if target.endswith(".csv"):
            ctype = "text/csv; charset=utf-8"
        else:
            ctype = mimetypes.guess_type(target)[0] or "application/octet-stream"
            if ctype.startswith("text/") and "charset" not in ctype:
                ctype += "; charset=utf-8"
        with open(target, "rb") as f:
            data = f.read()
        download = bool(qs and qs.get("dl"))
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        # Files served from the "opened" folder are sanitised recovered artifacts shown to the
        # examiner. Lock them down so a preview cannot run scripts or reach the network.
        if (base + os.sep + "opened" + os.sep) in (target + os.sep):
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; img-src 'self' data:; "
                             "style-src 'unsafe-inline'; font-src 'self' data:; media-src 'self' data:")
        if download:
            fname = _slug(os.path.basename(job.case_dir)) + "_" + os.path.basename(target)
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
        self.end_headers()
        self.wfile.write(data)


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------

def run_ui(out_dir="cases", host="127.0.0.1", port=0, open_browser=True, usb=False,
           all_users=False):
    out_dir = os.path.abspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    server = ThreadingHTTPServer((host, port), Handler)
    server.app = {"out_dir": out_dir, "usb": usb, "all_users": all_users, "profiles": []}
    real_port = server.server_address[1]
    url = f"http://{host}:{real_port}/"
    print(f"\n{TOOL_NAME} {__version__} - graphical interface")
    print("=" * 56)
    print(f"Open this address in a browser if it does not open by itself:\n    {url}")
    print(f"Recovered cases are saved to:\n    {out_dir}")
    print("\nLeave this window open while you work. Close it (or press Ctrl+C) to quit.")
    print("=" * 56 + "\n")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        print("Revenant interface closed.")


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Revenant</title>
<style>
:root{
  --ink:#1c1d21; --muted:#6b6d76; --line:#e4e4e7; --bg:#f4f4f5; --panel:#ffffff;
  --accent:#263243; --accent-ink:#ffffff; --del:#b42318; --ok:#2563eb;
  --hi:#b42318; --med:#b54708; --low:#6b6d76;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
  font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
header{background:var(--accent);color:var(--accent-ink);padding:20px 28px}
header h1{margin:0;font-size:20px;letter-spacing:.3px;font-weight:600}
header .sub{color:#c4cdda;font-size:12.5px;margin-top:4px}
header .where{color:#c4cdda;font-size:12px;margin-top:8px;word-break:break-all}
main{max-width:980px;margin:0 auto;padding:24px 20px 80px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:20px 22px;margin:16px 0}
.step{display:flex;align-items:center;gap:10px;margin:0 0 14px}
.step .num{width:24px;height:24px;border-radius:50%;background:var(--accent);color:#fff;
  font-size:13px;font-weight:600;display:flex;align-items:center;justify-content:center;flex:0 0 auto}
.step h2{margin:0;font-size:16px;font-weight:600}
.muted{color:var(--muted)}
.small{font-size:13px}
button{font:inherit;cursor:pointer;border-radius:8px;padding:9px 16px;border:1px solid var(--accent);
  background:var(--accent);color:#fff;font-weight:500}
button.secondary{background:#fff;color:var(--accent)}
button:disabled{opacity:.45;cursor:not-allowed}
button.link{background:none;border:none;color:var(--ok);padding:0;font-weight:500}
input[type=text]{font:inherit;padding:8px 11px;border:1px solid var(--line);border-radius:8px;width:100%}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
.field{flex:1;min-width:180px}
.field label{display:block;font-size:12.5px;color:var(--muted);margin-bottom:4px}
table{width:100%;border-collapse:collapse;margin-top:12px;font-size:13.5px}
th{text-align:left;color:var(--muted);font-weight:600;font-size:12px;border-bottom:1px solid var(--line);padding:7px 8px}
td{padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
tr.pick{cursor:pointer}
tr.pick:hover{background:#fafafb}
tr.pick.sel{background:#eef2f7}
.badge{display:inline-block;font-size:11px;padding:1px 7px;border-radius:999px;margin-left:6px;border:1px solid var(--line);color:var(--muted)}
.badge.use{background:#eef2f7;border-color:#d4ddea;color:#2b3a4d}
.badge.run{background:#fff7ed;border-color:#fed7aa;color:#b54708}
.chip{display:inline-block;font-size:11px;font-weight:600;padding:1px 8px;border-radius:999px}
.chip.Deleted{background:#fef3f2;color:var(--del)}
.chip.Live{background:#eff6ff;color:var(--ok)}
.conf.High{color:var(--hi);font-weight:600}
.conf.Medium{color:var(--med);font-weight:600}
.conf.Low{color:var(--low)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:4px 0 2px}
.stat{border:1px solid var(--line);border-radius:9px;padding:12px 14px}
.stat .n{font-size:24px;font-weight:700}
.stat .n.del{color:var(--del)}
.stat .l{font-size:12px;color:var(--muted)}
.bar{height:12px;background:#edeef0;border-radius:999px;overflow:hidden;border:1px solid var(--line)}
.bar > i{display:block;height:100%;width:0;background:var(--accent);transition:width .25s}
.bar.indet > i{width:35%;animation:slide 1.1s infinite ease-in-out}
@keyframes slide{0%{margin-left:-35%}100%{margin-left:100%}}
.urlcell{max-width:430px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.urlcell a{color:#1849a9;text-decoration:none}
.hidden{display:none}
.note{font-size:12.5px;color:var(--muted);margin-top:10px}
.terms{display:flex;flex-wrap:wrap;gap:8px}
.term{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line);border-radius:999px;
  padding:5px 11px;font-size:13px;background:#fafafb}
.term input{margin:0}
.term .k{font-size:10.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.4px}
.term.off{opacity:.45}
.found{color:var(--live);font-weight:600}
.notfound{color:var(--muted)}
.nowrap{white-space:nowrap}
:root{--live:#067647}
label.chk{display:flex;gap:9px;align-items:flex-start;padding:9px 0;border-top:1px solid var(--line)}
label.chk:first-of-type{border-top:none}
label.chk input{margin-top:3px}
label.chk .t{font-weight:500}
label.chk .d{font-size:12.5px;color:var(--muted)}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:4px}
select{font:inherit;padding:8px 11px;border:1px solid var(--line);border-radius:8px}
.err{color:var(--del);font-size:13.5px;margin-top:8px}
footer{max-width:980px;margin:0 auto;padding:0 20px 40px;color:var(--muted);font-size:12px}
</style></head>
<body>
<header>
  <h1>Revenant</h1>
  <div class="sub">Deleted browser history recovery &middot; Chrome, Brave, Edge, Chromium</div>
  <div class="where" id="where"></div>
</header>
<main>

  <section class="card">
    <div class="step"><div class="num">1</div><h2>Find browser profiles on this computer</h2></div>
    <div class="row">
      <button id="scan">Scan this computer</button>
      <span class="muted small" id="scanmsg"></span>
    </div>
    <div id="profwrap" class="hidden">
      <table id="proftable">
        <thead><tr><th></th><th>Browser</th><th>User</th><th>Profile</th><th>Last activity</th></tr></thead>
        <tbody id="profbody"></tbody>
      </table>
      <div class="note" id="deniednote"></div>
    </div>
  </section>

  <section class="card hidden" id="whatcard">
    <div class="step"><div class="num">2</div><h2>Choose what to recover</h2></div>
    <label class="chk">
      <input type="checkbox" checked disabled>
      <span><span class="t">Browsing history, tabs &amp; deleted URLs</span>
      <span class="d">Always included. Deleted entries are carved from the history database and side files.</span></span>
    </label>
    <label class="chk">
      <input type="checkbox" id="optcache">
      <span><span class="t">Disk cache (recover cached pages)</span>
      <span class="d">Finds extra pages, titles and images left in the browser cache. This can be tens of
      thousands of files and is much slower &mdash; leave off for a quick scan.</span></span>
    </label>
    <div class="row" style="margin-top:14px">
      <div class="field"><label>Case ID</label><input type="text" id="caseid" placeholder="e.g. CASE-001"></div>
      <div class="field"><label>Examiner</label><input type="text" id="examiner" placeholder="your name"></div>
    </div>
    <div class="row" style="margin-top:14px">
      <button id="recover" disabled>Recover selected profile</button>
      <span class="muted small" id="pickmsg">Select a profile above first.</span>
    </div>
  </section>

  <section class="card hidden" id="progcard">
    <div class="step"><div class="num">3</div><h2>Recovering</h2></div>
    <div id="phase" class="small muted" style="margin-bottom:8px">Starting&hellip;</div>
    <div class="bar" id="bar"><i id="fill"></i></div>
    <div class="row small muted" style="justify-content:space-between;margin-top:8px">
      <span id="count"></span><span id="elapsed"></span>
    </div>
    <div class="err hidden" id="progerr"></div>
  </section>

  <section class="card hidden" id="rescard">
    <div class="step"><div class="num">4</div><h2>Results</h2></div>
    <div class="cards" id="statcards"></div>
    <div class="toolbar">
      <input type="text" id="search" placeholder="Search URLs and titles&hellip;" style="flex:1;min-width:220px">
      <select id="statusf">
        <option value="all">All</option>
        <option value="Deleted">Deleted only</option>
        <option value="Live">Live only</option>
      </select>
      <button class="secondary" id="openreport">Open full report</button>
      <button class="secondary" id="savereport">Save report (.html)</button>
      <button class="secondary" id="savecsv">Save URLs (.csv)</button>
    </div>
    <div class="note" id="savenote"></div>
    <div class="note" id="shownote"></div>
    <table>
      <thead><tr><th>Status</th><th>Confidence</th><th>Last seen</th><th>Title</th><th>URL</th></tr></thead>
      <tbody id="resbody"></tbody>
    </table>

    <div id="filesblock" class="hidden" style="margin-top:22px;border-top:1px solid var(--line);padding-top:16px">
      <div class="small" style="margin-bottom:8px"><b>Recovered files</b>
        <span class="muted">&mdash; pages, images and documents rebuilt from the cache. Each file is
        cleaned by CDR_Tech before it opens, so active content (macros, scripts, hidden payloads) is removed first.</span></div>
      <div class="row">
        <button id="extractbtn" class="secondary">Extract recovered files</button>
        <span class="muted small" id="filesmsg"></span>
      </div>
      <div id="filestablewrap" class="hidden" style="margin-top:12px">
        <input type="text" id="filesearch" placeholder="Search recovered files&hellip;" style="width:100%;margin-bottom:2px">
        <table>
          <thead><tr><th>Type</th><th>File</th><th>Size</th><th>Source URL</th><th></th></tr></thead>
          <tbody id="filesbody"></tbody>
        </table>
      </div>
      <div class="err hidden" id="fileerr"></div>
    </div>
  </section>

  <section class="card hidden" id="casecard">
    <div class="step"><div class="num">5</div><h2>Check against a case file <span class="muted" style="font-weight:400;font-size:13px">(optional)</span></h2></div>
    <p class="muted small" style="margin-top:0">Upload the written case or brief as a PDF. Revenant reads its
    text and pulls out things to look for &mdash; URLs, domains, emails, quoted phrases and listed keywords.
    You review and edit the list, then it checks each one against everything recovered above. Use a text PDF
    (a scanned image of a page has no text to read).</p>
    <div class="row">
      <input type="file" id="pdffile" accept="application/pdf,.pdf">
      <button id="uploadpdf" class="secondary" disabled>Read case file</button>
      <span class="muted small" id="casemsg"></span>
    </div>
    <div id="termwrap" class="hidden" style="margin-top:16px">
      <div class="small" style="margin-bottom:6px"><b>Terms to search for.</b>
        <span class="muted">Uncheck anything you don&rsquo;t want searched, or add your own.</span></div>
      <div id="terms"></div>
      <div class="row" style="margin-top:10px">
        <input type="text" id="addterm" placeholder="Add a term&hellip;" style="flex:1;min-width:200px">
        <button class="secondary" id="addbtn">Add</button>
      </div>
      <div class="row" style="margin-top:14px">
        <button id="matchbtn">Match against recovered data</button>
        <span class="muted small" id="matchmsg"></span>
      </div>
    </div>
    <div id="casereswrap" class="hidden" style="margin-top:16px">
      <div class="cards" id="casestats"></div>
      <table>
        <thead><tr><th>Result</th><th>Term</th><th>Matches</th><th>Top evidence</th></tr></thead>
        <tbody id="casebody"></tbody>
      </table>
      <div class="note">These results are included when you open or save the full report.</div>
    </div>
  </section>

</main>
<footer id="foot"></footer>

<script>
const $ = s => document.querySelector(s);
let PROFILES = [], SEL = null, JOB = null, ROWS = [], POLL = null, REPORT_URL = null;
let FILES = [], CDR_OK = false;
function fsize(n){ n=n||0; if(n<1024) return n+" B"; if(n<1048576) return (n/1024).toFixed(0)+" KB"; return (n/1048576).toFixed(1)+" MB"; }
function ftype(ct){ return ((ct||"").split("/")[1]||(ct||"").split("/")[0]||"file").split(";")[0].toUpperCase().slice(0,8); }

function esc(s){return (s||"").replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
function mmss(s){s=Math.round(s||0);return Math.floor(s/60)+":"+String(s%60).padStart(2,"0");}

async function jget(u){const r=await fetch(u);return r.json();}
async function jpost(u,b){const r=await fetch(u,{method:"POST",headers:{"Content-Type":"application/json"},
  body:JSON.stringify(b||{})});return r.json();}

$("#scan").onclick = async () => {
  $("#scan").disabled = true; $("#scanmsg").textContent = "Scanning…";
  const d = await jget("/api/profiles");
  $("#scan").disabled = false;
  if(d.error){ $("#scanmsg").textContent = "Error: "+d.error; return; }
  PROFILES = d.profiles;
  renderProfiles();
};

function renderProfiles(){
  const ok = PROFILES.filter(p=>p.status==="ok");
  const denied = PROFILES.filter(p=>p.status!=="ok");
  $("#scanmsg").textContent = ok.length+" profile"+(ok.length===1?"":"s")+" found";
  const body = $("#profbody"); body.innerHTML = "";
  ok.forEach(p=>{
    const tr = document.createElement("tr"); tr.className="pick";
    let name = esc(p.display||p.folder);
    if(p.last_used) name += '<span class="badge use">last used</span>';
    if(p.running) name += '<span class="badge run">browser open</span>';
    if(!p.has_cache) name += '<span class="badge">no cache</span>';
    tr.innerHTML = '<td><input type="radio" name="prof"></td>'+
      '<td>'+esc(p.browser)+'</td><td>'+esc(p.user)+'</td><td>'+name+'</td>'+
      '<td class="muted small">'+esc(p.history_modified)+'</td>';
    tr.onclick = ()=>{ selectProfile(p.index, tr); };
    body.appendChild(tr);
  });
  $("#deniednote").textContent = denied.length
    ? (denied.length+" location(s) could not be read. Run as administrator / with Full Disk Access to include other users.")
    : "";
  $("#profwrap").classList.remove("hidden");
  $("#whatcard").classList.remove("hidden");
}

function selectProfile(idx, tr){
  SEL = idx;
  document.querySelectorAll("#profbody tr").forEach(r=>r.classList.remove("sel"));
  tr.classList.add("sel");
  tr.querySelector("input[type=radio]").checked = true;
  $("#recover").disabled = false;
  $("#pickmsg").textContent = "";
}

$("#recover").onclick = async () => {
  if(SEL===null) return;
  $("#recover").disabled = true;
  const d = await jpost("/api/recover",{
    index: SEL, include_cache: $("#optcache").checked,
    case_id: $("#caseid").value, examiner: $("#examiner").value });
  if(d.error){ $("#recover").disabled=false; $("#pickmsg").textContent="Error: "+d.error; return; }
  JOB = d.job; REPORT_URL = null;
  $("#progcard").classList.remove("hidden");
  $("#rescard").classList.add("hidden");
  $("#progerr").classList.add("hidden");
  $("#progcard").scrollIntoView({behavior:"smooth",block:"nearest"});
  POLL = setInterval(poll, 400); poll();
};

async function poll(){
  const s = await jget("/api/job?id="+JOB);
  if(s.error) return;
  const phases = {starting:"Starting…", copying:"Copying & hashing evidence files…",
    analyzing:"Analyzing recovered data…", done:"Done", error:"Error"};
  $("#phase").textContent = phases[s.phase]||s.phase;
  const bar = $("#bar");
  if(s.phase==="copying" && s.total){
    bar.classList.remove("indet");
    $("#fill").style.width = Math.round(100*s.done/s.total)+"%";
    $("#count").textContent = s.done.toLocaleString()+" / "+s.total.toLocaleString()+" files  ("+
      Math.round(s.bytes/1048576)+" MB)";
  } else if(s.phase==="analyzing"){
    bar.classList.add("indet"); $("#count").textContent = "";
  } else if(s.phase==="done"){
    bar.classList.remove("indet"); $("#fill").style.width="100%";
  }
  $("#elapsed").textContent = "elapsed "+mmss(s.elapsed);
  if(s.phase==="done"){ clearInterval(POLL); showResults(s); }
  if(s.phase==="error"){ clearInterval(POLL);
    $("#progerr").textContent = "Recovery failed: "+(s.error||"unknown error");
    $("#progerr").classList.remove("hidden"); $("#recover").disabled=false; }
}

async function showResults(s){
  const d = await jget("/api/results?id="+JOB);
  ROWS = d.rows||[]; const sum = d.summary||{};
  $("#statcards").innerHTML =
    stat(sum.live,"Live URLs") + stat(sum.deleted,"Deleted recovered",true) +
    stat(sum.high,"High") + stat(sum.medium,"Medium") + stat(sum.low,"Low") +
    stat(sum.cache_entries,"Cache entries");
  $("#recover").disabled = false;
  $("#rescard").classList.remove("hidden");
  renderRows();
  // reset + reveal the recovered-files block (only when the disk cache was recovered)
  FILES = []; $("#filestablewrap").classList.add("hidden"); $("#fileerr").classList.add("hidden");
  $("#filesmsg").textContent = ""; $("#extractbtn").disabled = false;
  $("#extractbtn").textContent = "Extract recovered files";
  $("#filesblock").classList.toggle("hidden", !s.include_cache);
  if(s.include_cache && !CDR_OK)
    $("#filesmsg").textContent = "CDR_Tech not found — files can be extracted but not opened safely.";
  // reset + reveal the case-file step for this new recovery
  TERMS = []; $("#termwrap").classList.add("hidden"); $("#casereswrap").classList.add("hidden");
  $("#casemsg").textContent = ""; $("#pdffile").value = "";
  $("#casecard").classList.remove("hidden");
  $("#rescard").scrollIntoView({behavior:"smooth",block:"nearest"});
}
function stat(n,l,del){return '<div class="stat"><div class="n'+(del?' del':'')+'">'+
  (n||0).toLocaleString()+'</div><div class="l">'+l+'</div></div>';}

function renderRows(){
  const q = $("#search").value.trim().toLowerCase();
  const sf = $("#statusf").value;
  let rows = ROWS;
  if(sf!=="all") rows = rows.filter(r=>r.status===sf);
  if(q) rows = rows.filter(r=>r.url.toLowerCase().includes(q)||r.title.toLowerCase().includes(q));
  const CAP = 1000, shown = rows.slice(0,CAP);
  $("#shownote").textContent = rows.length>CAP
    ? ("Showing first "+CAP+" of "+rows.length.toLocaleString()+" matches — narrow your search to see the rest.")
    : (rows.length.toLocaleString()+" match"+(rows.length===1?"":"es"));
  const body = $("#resbody");
  body.innerHTML = shown.map(r=>
    '<tr><td><span class="chip '+r.status+'">'+r.status+'</span></td>'+
    '<td class="conf '+r.confidence+'">'+esc(r.confidence)+'</td>'+
    '<td class="muted small" style="white-space:nowrap">'+esc(r.last_seen)+'</td>'+
    '<td>'+esc(r.title)+'</td>'+
    '<td class="urlcell" title="'+esc(r.url)+'">'+esc(r.url)+'</td></tr>').join("");
}
$("#search").oninput = renderRows;
$("#statusf").onchange = renderRows;

async function buildReport(btn, busyText, doneText){
  if(!REPORT_URL){
    btn.disabled=true; const was=btn.textContent; btn.textContent=busyText;
    const d = await jpost("/api/report?id="+JOB,{});
    btn.disabled=false; btn.textContent=was;
    if(d.error){ alert("Could not build report: "+d.error); return null; }
    REPORT_URL = d.url;
  }
  return REPORT_URL;
}
function download(url, note){
  const a=document.createElement("a"); a.href=url; a.download=""; document.body.appendChild(a);
  a.click(); a.remove();
  if(note) $("#savenote").textContent = note;
}

$("#openreport").onclick = async () => {
  const url = await buildReport($("#openreport"),"Building report…");
  if(url) window.open(url,"_blank");
};
$("#savereport").onclick = async () => {
  const url = await buildReport($("#savereport"),"Preparing…");
  if(url) download(url+"?dl=1","Report saved to your Downloads folder. The full case (evidence, hashes, chain of custody) also stays in the cases folder.");
};
$("#savecsv").onclick = async () => {
  const url = await buildReport($("#savecsv"),"Preparing…");
  if(url) download(url.replace(/report\.html$/,"recovered_urls.csv")+"?dl=1",
    "Recovered URLs saved as a spreadsheet (.csv) to your Downloads folder.");
};

// ---- Recovered files (open via CDR_Tech) ----
$("#extractbtn").onclick = async () => {
  $("#extractbtn").disabled = true; $("#extractbtn").textContent = "Extracting…";
  $("#fileerr").classList.add("hidden");
  const d = await jpost("/api/extractfiles?id="+JOB, {});
  $("#extractbtn").textContent = "Re-extract";
  $("#extractbtn").disabled = false;
  if(d.error){ $("#fileerr").textContent = d.error; $("#fileerr").classList.remove("hidden"); return; }
  FILES = d.files || []; CDR_OK = !!d.cdr;
  $("#filesmsg").textContent = FILES.length
    ? (FILES.length.toLocaleString()+" file"+(FILES.length===1?"":"s")+" recovered from the cache"
       + (CDR_OK ? "" : " — CDR_Tech not found, opening is disabled"))
    : "No openable files were found in the cache.";
  $("#filestablewrap").classList.toggle("hidden", !FILES.length);
  renderFiles();
};
function renderFiles(){
  const q = ($("#filesearch").value||"").trim().toLowerCase();
  let rows = FILES;
  if(q) rows = rows.filter(f=>(f.name+" "+f.url+" "+f.title).toLowerCase().includes(q));
  const CAP = 500, shown = rows.slice(0,CAP);
  $("#filesbody").innerHTML = shown.map((f,i)=>{
    const gi = FILES.indexOf(f);
    const canOpen = CDR_OK && f.cdr_supported;
    const btn = canOpen
      ? '<button class="link" data-open="'+gi+'">Open safely</button>'
      : '<span class="muted small" title="CDR_Tech cannot sanitise this type">'+(CDR_OK?'not supported':'unavailable')+'</span>';
    return '<tr><td class="muted small nowrap">'+esc(ftype(f.content_type))+'</td>'+
      '<td>'+esc(f.name)+'<div class="muted small" data-st="'+gi+'"></div></td>'+
      '<td class="muted small nowrap">'+fsize(f.size)+'</td>'+
      '<td class="urlcell" title="'+esc(f.url)+'">'+esc(f.url)+'</td>'+
      '<td class="nowrap">'+btn+'</td></tr>';
  }).join("");
  $("#filesbody").querySelectorAll("button[data-open]").forEach(b=>{
    b.onclick = ()=>openFile(+b.dataset.open, b);
  });
}
$("#filesearch").oninput = renderFiles;
async function openFile(i, btn){
  const f = FILES[i]; if(!f) return;
  const st = document.querySelector('[data-st="'+i+'"]');
  btn.disabled = true; btn.textContent = "Cleaning…"; if(st) st.textContent = "";
  const d = await jpost("/api/openfile?id="+JOB, {name: f.name});
  btn.disabled = false; btn.textContent = "Open safely";
  if(!d.ok){ if(st){ st.innerHTML='<span class="found" style="color:var(--del)">'+esc(d.error||"could not open")+'</span>'; } return; }
  const n = (d.threats||[]).length;
  const tnote = n ? (n+" threat"+(n===1?"":"s")+" removed") : "no threats found";
  if(d.blocked){
    if(st) st.innerHTML = '<span style="color:var(--del)">Blocked by CDR_Tech — dangerous content ('+esc(tnote)+')</span>';
    return;
  }
  if(st) st.innerHTML = '<span class="found">Cleaned ('+esc(tnote)+')</span> — opened in a new tab';
  window.open(d.clean_url, "_blank");
}

// ---- Case file (step 5) ----
let TERMS = [];
$("#pdffile").onchange = () => { $("#uploadpdf").disabled = !$("#pdffile").files.length; };

$("#uploadpdf").onclick = async () => {
  const f = $("#pdffile").files[0]; if(!f || !JOB) return;
  $("#uploadpdf").disabled = true; $("#casemsg").textContent = "Reading…";
  try{
    const buf = await f.arrayBuffer();
    const r = await fetch("/api/casefile?id="+JOB, {method:"POST",
      headers:{"Content-Type":"application/pdf","X-Filename":f.name.replace(/[^\x20-\x7e]/g,"_")},
      body: buf});
    const d = await r.json();
    $("#uploadpdf").disabled = false;
    if(d.error){ $("#casemsg").textContent = "Error: "+d.error; return; }
    TERMS = (d.terms||[]).map(t=>({term:t.term, kind:t.kind, on:true}));
    $("#casemsg").textContent = d.terms.length+" term"+(d.terms.length===1?"":"s")+
      " found in "+esc(d.name)+" ("+d.chars.toLocaleString()+" characters of text)";
    renderTerms(); $("#termwrap").classList.remove("hidden");
    $("#casereswrap").classList.add("hidden");
  }catch(e){ $("#uploadpdf").disabled=false; $("#casemsg").textContent="Error: "+e; }
};

function renderTerms(){
  if(!TERMS.length){ $("#terms").innerHTML='<span class="muted small">No terms &mdash; add your own below.</span>'; return; }
  $("#terms").className = "terms";
  $("#terms").innerHTML = TERMS.map((t,i)=>
    '<label class="term'+(t.on?'':' off')+'"><input type="checkbox" data-i="'+i+'"'+(t.on?' checked':'')+'>'+
    '<span>'+esc(t.term)+'</span><span class="k">'+esc(t.kind)+'</span></label>').join("");
  $("#terms").querySelectorAll("input").forEach(cb=>{
    cb.onchange = ()=>{ TERMS[+cb.dataset.i].on = cb.checked;
      cb.closest(".term").classList.toggle("off", !cb.checked); };
  });
}
$("#addbtn").onclick = () => {
  const v = $("#addterm").value.trim(); if(!v) return;
  TERMS.push({term:v, kind:"keyword", on:true}); $("#addterm").value="";
  renderTerms();
};
$("#addterm").onkeydown = e => { if(e.key==="Enter"){ e.preventDefault(); $("#addbtn").click(); } };

$("#matchbtn").onclick = async () => {
  const terms = TERMS.filter(t=>t.on).map(t=>({term:t.term, kind:t.kind}));
  if(!terms.length){ $("#matchmsg").textContent = "Select at least one term."; return; }
  $("#matchbtn").disabled = true; $("#matchmsg").textContent = "Matching…";
  const d = await jpost("/api/casematch?id="+JOB, {terms});
  $("#matchbtn").disabled = false;
  if(d.error){ $("#matchmsg").textContent = "Error: "+d.error; return; }
  $("#matchmsg").textContent = "";
  REPORT_URL = null;                       // report must be rebuilt to include the case section
  renderCaseResults(d);
};

function renderCaseResults(d){
  const s = d.summary||{};
  $("#casestats").innerHTML =
    stat(s.terms,"Terms checked") + stat(s.met,"Found") +
    stat(s.unmet,"Not found") + stat(s.hits,"Total matches");
  const body = $("#casebody");
  body.innerHTML = (d.matches||[]).map(m=>{
    const res = m.met ? '<span class="found">Found</span>' : '<span class="notfound">Not found</span>';
    let ev = "—";
    const hits = m.hits||[];
    if(hits.length){
      ev = hits.slice(0,3).map(h=>
        '<div class="small"><span class="chip '+h.status+'">'+h.status+'</span> '+
        '<span title="'+esc(h.url)+'">'+esc((h.title||h.url).slice(0,70))+'</span></div>').join("");
      if(m.count>3) ev += '<div class="muted small">+ '+(m.count-3)+' more</div>';
    } else if((m.searched_queries||[]).length){
      ev = '<div class="muted small">search queries: '+esc(m.searched_queries.slice(0,5).join(", "))+'</div>';
    }
    return '<tr><td class="nowrap">'+res+'</td><td><b>'+esc(m.term)+'</b> '+
      '<span class="muted small">('+esc(m.kind)+')</span></td>'+
      '<td>'+m.count+'</td><td>'+ev+'</td></tr>';
  }).join("");
  $("#casereswrap").classList.remove("hidden");
  $("#casereswrap").scrollIntoView({behavior:"smooth",block:"nearest"});
}

(async ()=>{ // show where recovered cases are saved
  try{ const d = await jget("/api/config");
    $("#where").textContent = "Recovered cases are saved to: "+d.out_dir;
    CDR_OK = !!d.cdr;
    $("#foot").textContent = d.tool+" — running locally on this computer. Nothing is uploaded."
      + (d.cdr ? " CDR_Tech sanitiser connected." : "");
  }catch(e){}
})();
</script>
</body></html>"""
