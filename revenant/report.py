"""Write the HTML forensic report plus CSV / JSON exports."""

import csv
import html
import json
import os
from datetime import datetime

from . import TOOL_NAME, __version__
from .timeutil import fmt, iso, now_utc

E = html.escape


def _dt(v):
    return fmt(v) if isinstance(v, datetime) else ""


def _iso_to_local(value):
    try:
        return fmt(datetime.fromisoformat(value))
    except (TypeError, ValueError):
        return value or ""


def _json_default(o):
    if isinstance(o, datetime):
        return iso(o)
    if isinstance(o, bytes):
        return o.hex()
    if hasattr(o, "__dict__"):
        return o.__dict__
    return str(o)


SOURCE_CLASS = {
    "History (live)": "s-live", "History (carved row)": "s-carve", "History (carved visit)": "s-carve",
    "History (carved index)": "s-carve", "Session file": "s-sess", "Disk cache (page)": "s-cache",
    "Disk cache (deleted entry)": "s-cache",
}


def _badge(src):
    cls = SOURCE_CLASS.get(src, "s-other")
    return f'<span class="badge {cls}">{E(src)}</span>'


def _short(url, n=90):
    return url if len(url) <= n else url[:n - 1] + "…"


def write_exports(findings, out_dir):
    with open(os.path.join(out_dir, "recovered_urls.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["status", "confidence", "url", "title", "first_seen_utc", "last_seen_utc",
                    "sources", "observations", "transitions"])
        for u in findings["urls"]:
            w.writerow([u["status"], u["confidence"] or "", u["url"], u["title"], iso(u["first_seen"]) or "",
                        iso(u["last_seen"]) or "", "; ".join(u["sources"]), u["observations"],
                        "; ".join(u["transitions"])])
    with open(os.path.join(out_dir, "timeline.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["time_utc", "status", "source", "url", "title", "transition", "detail"])
        for e in findings["timeline"]:
            w.writerow([iso(e["time"]), e["status"], e["source"], e["url"], e["title"] or "",
                        e["transition"], e["detail"]])
    slim = {k: v for k, v in findings.items() if k not in ("live",)}
    slim["cache"] = {k: v for k, v in findings["cache"].items() if k != "raw"}
    slim["carving"] = [{
        "database": r.database, "page_size": r.page_size, "page_count": r.page_count,
        "freelist_pages": r.freelist_count, "free_bytes": r.free_bytes,
        "zero_ratio": r.zero_ratio, "secure_delete_suspected": r.secure_delete_suspected,
        "verdict": r.verdict(), "journal_pages": r.journal_pages, "wal_frames": r.wal_frames,
        "records": [{"table": c.table, "rowid": c.rowid, "source": c.source, "offset": c.offset,
                     "values": c.values} for c in r.records],
        "errors": r.errors,
    } for r in findings["carving"]]
    with open(os.path.join(out_dir, "findings.json"), "w", encoding="utf-8") as f:
        json.dump(slim, f, indent=2, default=_json_default)


def _case_section(case_match, E):
    """Render the 'Case file requirements' section, or '' when no case file was matched."""
    if not case_match or not case_match.get("matches"):
        return ""
    matches = case_match["matches"]
    met = sum(1 for m in matches if m["met"])
    rows = []
    for m in matches:
        if m["met"]:
            result = '<span class="st st-live">Found</span>'
        else:
            result = ('<span class="st" style="color:var(--muted);background:#eceef2">'
                      'Not found</span>')
        detail = ""
        hits = m.get("hits") or []
        if hits:
            lis = []
            for h in hits[:25]:
                tag = (h.get("status") or "").lower()
                lis.append(
                    f'<li style="margin:5px 0"><span class="st st-{tag}">{E(h.get("status"))}</span> '
                    f'{E(h.get("title") or h.get("url"))}<br>'
                    f'<span class="sub">{E(h.get("url"))}</span><br>'
                    f'<span class="sub">{E(h.get("last_seen"))} &middot; {E(h.get("sources"))}</span></li>')
            more = (f'<li class="sub">&hellip; and {m["count"] - 25} more match(es); '
                    "see recovered_urls.csv.</li>") if m["count"] > 25 else ""
            detail = f'<ul style="margin:4px 0;padding-left:16px;list-style:none">{"".join(lis)}{more}</ul>'
        if m.get("searched_queries"):
            q = ", ".join(E(t) for t in m["searched_queries"][:10])
            detail += f'<div class="sub">Matched search queries: {q}</div>'
        rows.append(
            f'<tr><td class="nowrap">{result}</td>'
            f'<td><b>{E(m["term"])}</b> <span class="sub">({E(m.get("kind", ""))})</span></td>'
            f'<td>{m["count"]}</td><td>{detail or "&mdash;"}</td></tr>')
    name = E(case_match.get("pdf_name") or "case file")
    return (
        '<h2>Case file requirements</h2>'
        f'<p class="sub">Terms taken from the uploaded case file (<b>{name}</b>), reviewed by the '
        f'examiner, matched against the recovered data. {met} of {len(matches)} term(s) were found.</p>'
        '<div class="scroll"><table>'
        '<tr><th>Result</th><th>Term</th><th>Matches</th><th>Evidence</th></tr>'
        f'{"".join(rows)}</table></div>')


def write_report(case, findings, out_dir, case_match=None):
    os.makedirs(out_dir, exist_ok=True)
    write_exports(findings, out_dir)
    urls = findings["urls"]
    deleted = [u for u in urls if u["status"] == "Deleted"]
    live = [u for u in urls if u["status"] == "Live"]
    by_conf = {c: sum(1 for u in deleted if u["confidence"] == c) for c in ("High", "Medium", "Low")}
    del_searches = [s for s in findings["searches"] if s["deleted"]]
    hist_carve = next((r for r in findings["carving"] if r.database == "History"), None)

    # ---- key findings in plain words
    key = []
    if hist_carve and hist_carve.secure_delete_suspected:
        key.append("The History database's free space is zero-filled, which means Chrome overwrote "
                   "deleted rows (SQLite secure_delete). Deleted entries were therefore recovered "
                   "from other artifacts that deletion does not clean.")
    elif hist_carve and hist_carve.records:
        key.append(f"{len(hist_carve.records)} deleted records were carved directly out of the "
                   "History database's free space.")
    if deleted:
        key.append(f"{len(deleted)} URLs were found in browser artifacts but are absent from live "
                   f"history ({by_conf['High']} high, {by_conf['Medium']} medium, {by_conf['Low']} "
                   "low confidence).")
    else:
        key.append("No URLs were found outside live history.")
    if del_searches:
        key.append(f"{len(del_searches)} search terms were recovered from deleted activity.")
    if not case.get("cache_path"):
        key.append("No disk cache was found for this profile, so cache-based recovery was not "
                   "possible. Check that this is the profile the user actually browses with.")
    last_visit = max((v["time"] for v in findings.get("live", {}).get("visits", []) if v.get("time")),
                     default=None)
    if last_visit:
        key.append(f"Most recent visit in live history: {fmt(last_visit)}.")
    if case.get("browser_running_at_acquisition"):
        key.append("The browser was running during acquisition; some files may have changed while copied.")

    # ---- tables
    def url_rows(rows):
        out = []
        for u in rows:
            conf = u["confidence"] or ""
            conf_html = f'<span class="conf c-{conf.lower()}">{conf}</span>' if conf else ""
            trans_html = f'<div class="sub">{E(", ".join(u["transitions"]))}</div>' if u["transitions"] else ""
            badges = "".join(_badge(s) for s in u["sources"])
            out.append(
                f'<tr data-status="{u["status"]}"><td><span class="st st-{u["status"].lower()}">{u["status"]}</span>'
                f'{conf_html}</td>'
                f'<td class="url"><a href="{E(u["url"])}" title="{E(u["url"])}" rel="noreferrer">{E(_short(u["url"]))}</a>'
                f'<div class="sub">{E(u["title"] or "")}</div></td>'
                f'<td class="nowrap">{_dt(u["first_seen"])}</td><td class="nowrap">{_dt(u["last_seen"])}</td>'
                f'<td>{badges}{trans_html}</td></tr>')
        return "\n".join(out)

    timeline_rows = "\n".join(
        f'<tr data-status="{e["status"]}"><td class="nowrap">{_dt(e["time"])}</td>'
        f'<td><span class="st st-{e["status"].lower()}">{e["status"]}</span></td><td>{_badge(e["source"])}</td>'
        f'<td class="url"><span title="{E(e["url"])}">{E(_short(e["url"], 80))}</span>'
        f'<div class="sub">{E(e["title"] or "")}</div></td>'
        f'<td class="sub">{E(e["transition"])} {E(e["detail"])}</td></tr>'
        for e in findings["timeline"])

    def status_pill(deleted_flag):
        return ('<span class="st st-deleted">Deleted</span>' if deleted_flag
                else '<span class="st st-live">Live</span>')

    search_rows = "\n".join(
        f'<tr><td><b>{E(s["term"])}</b></td><td>{status_pill(s["deleted"])}</td>'
        f'<td class="nowrap">{_dt(s.get("time"))}</td><td class="sub">{E(s["source"])}</td></tr>'
        for s in sorted(findings["searches"], key=lambda s: (not s["deleted"], s["term"])))

    def carve_row(r):
        zero = "" if r.zero_ratio is None else f"{100 * r.zero_ratio:.1f}%"
        cls = "warn" if r.secure_delete_suspected else ""
        errs = ("<br>" + E("; ".join(r.errors))) if r.errors else ""
        return (f'<tr><td><b>{E(r.database)}</b></td><td>{r.page_size}</td><td>{r.page_count}</td>'
                f'<td>{r.freelist_count}</td><td>{r.free_bytes:,}</td><td>{zero}</td>'
                f'<td>{r.journal_pages}/{r.wal_frames}</td><td><b>{len(r.records)}</b></td>'
                f'<td class="{cls}">{E(r.verdict())}{errs}</td></tr>')

    carve_rows = "\n".join(carve_row(r) for r in findings["carving"])

    sess_rows = "\n".join(
        f'<tr><td>{E(s["file"])}</td><td>{s["navigations"]}</td><td class="sub">{E(s["status"])}</td></tr>'
        for s in findings["session_files"]) or '<tr><td colspan="3">No session files</td></tr>'

    res_sites = sorted(findings["cache"].get("resources_by_site", {}).items(), key=lambda kv: -kv[1])[:25]
    site_rows = "\n".join(f"<tr><td>{E(str(k))}</td><td>{v}</td></tr>" for k, v in res_sites) \
        or '<tr><td colspan="2">None</td></tr>'

    def manifest_row(m):
        if m.get("error"):
            return (f'<tr><td>&#10008;</td><td>{E(m["source"])}</td><td></td>'
                    f'<td>not copied: {E(m["error"])}</td></tr>')
        ok = "&#10004;" if m["copy_verified"] and m["source_unchanged"] else "&#9888;"
        return (f'<tr><td>{ok}</td><td>{E(m["copy"])}</td><td>{m["size"]:,}</td>'
                f'<td class="hash">{m["sha256_copy"]}</td></tr>')

    manifest_rows = "\n".join(manifest_row(m) for m in case.get("manifest", []))

    downloads = findings.get("downloads") or []
    dl_rows = "\n".join(
        f'<tr><td class="nowrap">{_dt(d.get("time"))}</td><td>{E(str(d.get("target_path") or ""))}</td>'
        f'<td class="url">{E(_short(str(d.get("tab_url") or ""), 70))}</td></tr>' for d in downloads) \
        or '<tr><td colspan="3">No downloads in live history</td></tr>'

    generated = fmt(now_utc())
    doc = TEMPLATE.format(
        title=E(f"{TOOL_NAME} report – {case.get('case_id', '')}"),
        tool=E(f"{TOOL_NAME} {__version__}"), case_id=E(case.get("case_id", "")),
        examiner=E(case.get("examiner", "")), browser=E(case.get("browser", "")),
        profile=E(case.get("profile_path", "")), generated=E(generated),
        account=(f'<span>User account <b>{E(case["user_account"])}</b></span>' if case.get("user_account") else "")
        + (f'<span>Profile name <b>{E(case["profile_name"])}</b></span>' if case.get("profile_name") else ""),
        acquired=E(_iso_to_local(case.get("finished_utc"))),
        n_live=len(live), n_deleted=len(deleted), n_high=by_conf["High"], n_med=by_conf["Medium"],
        n_low=by_conf["Low"], n_search=len(del_searches), n_cache=findings["cache"].get("entries", 0),
        n_files=case.get("file_count", 0),
        key="".join(f"<li>{E(k)}</li>" for k in key),
        deleted_rows=url_rows(deleted) or '<tr><td colspan="5">No deleted URLs recovered.</td></tr>',
        live_rows=url_rows(live), timeline_rows=timeline_rows,
        n_timeline=len(findings["timeline"]),
        search_rows=search_rows or '<tr><td colspan="4">No search terms found.</td></tr>',
        carve_rows=carve_rows, sess_rows=sess_rows, site_rows=site_rows, dl_rows=dl_rows,
        cache_pages=findings["cache"].get("pages", 0), manifest_rows=manifest_rows,
        verified=case.get("files_verified", 0), unchanged=case.get("sources_unchanged", 0),
        notes=E(case.get("notes", "")),
        case_section=_case_section(case_match, E),
    )
    path = os.path.join(out_dir, "report.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    return path


TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{{--ink:#1d2433;--muted:#5d6678;--line:#e3e6ec;--bg:#f6f7f9;--card:#fff;--accent:#7a2e2e;
--del:#b42318;--del-bg:#fef3f2;--live:#067647;--live-bg:#ecfdf3;--warn:#b54708;--warn-bg:#fffaeb}}
*{{box-sizing:border-box}} body{{margin:0;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg)}}
header{{background:#141a26;color:#fff;padding:28px 40px}} header h1{{margin:0;font-size:22px;letter-spacing:.3px}}
header .tag{{color:#c9a3a3;text-transform:uppercase;font-size:11px;letter-spacing:2px}}
header .meta{{display:flex;flex-wrap:wrap;gap:6px 28px;margin-top:14px;color:#b9c0cc;font-size:13px}} header .meta b{{color:#fff;font-weight:600}}
main{{max-width:1240px;margin:0 auto;padding:28px 40px 60px}}
h2{{font-size:17px;margin:36px 0 10px;padding-bottom:6px;border-bottom:2px solid var(--line)}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px}}
.card .n{{font-size:28px;font-weight:700;line-height:1.1}} .card .l{{color:var(--muted);font-size:12px;margin-top:4px}}
.card.del .n{{color:var(--del)}} .card.live .n{{color:var(--live)}}
.key{{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:8px;padding:12px 18px;margin-top:14px}}
.key ul{{margin:6px 0;padding-left:18px}} .key li{{margin:4px 0}}
table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden;font-size:13px}}
th{{text-align:left;background:#eef0f4;color:#3b4252;font-weight:600;padding:8px 10px;font-size:12px;position:sticky;top:0}}
td{{padding:7px 10px;border-top:1px solid var(--line);vertical-align:top}}
td.url{{word-break:break-all;max-width:520px}} td.url a{{color:#1849a9;text-decoration:none}}
.sub{{color:var(--muted);font-size:12px}} .nowrap{{white-space:nowrap}} .hash{{font-family:ui-monospace,Menlo,monospace;font-size:11px;word-break:break-all}}
.st{{display:inline-block;font-size:11px;font-weight:700;padding:1px 7px;border-radius:10px;margin-right:4px}}
.st-deleted{{color:var(--del);background:var(--del-bg)}} .st-live{{color:var(--live);background:var(--live-bg)}}
.conf{{font-size:11px;padding:1px 6px;border-radius:4px;border:1px solid var(--line);color:var(--muted)}}
.c-high{{color:#fff;background:var(--del);border-color:var(--del)}} .c-medium{{color:var(--warn);border-color:#fec84b;background:var(--warn-bg)}}
.badge{{display:inline-block;font-size:11px;padding:1px 6px;margin:1px 3px 1px 0;border-radius:4px;background:#f2f4f7;color:#344054;border:1px solid #e4e7ec}}
.s-carve{{background:#fdf2fa;color:#9e165f;border-color:#fcceee}} .s-sess{{background:#eff8ff;color:#175cd3;border-color:#d1e9ff}}
.s-cache{{background:#fff6ed;color:#b93815;border-color:#fddcab}} .s-live{{background:var(--live-bg);color:var(--live);border-color:#abefc6}}
td.warn{{color:var(--warn);background:var(--warn-bg)}}
.tools{{display:flex;gap:8px;margin:8px 0}} .tools input{{flex:1;padding:7px 10px;border:1px solid var(--line);border-radius:6px;font:inherit}}
.tools button{{padding:6px 12px;border:1px solid var(--line);background:#fff;border-radius:6px;cursor:pointer;font:inherit}} .tools button.on{{background:#141a26;color:#fff}}
.scroll{{max-height:560px;overflow:auto;border-radius:8px}}
details{{margin-top:10px}} summary{{cursor:pointer;font-weight:600;color:#344054}}
.grid2{{display:grid;grid-template-columns:1fr 1fr;gap:16px}} @media(max-width:900px){{.grid2{{grid-template-columns:1fr}}main,header{{padding-left:16px;padding-right:16px}}}}
.method p,.method li{{color:#344054}} footer{{color:var(--muted);font-size:12px;margin-top:40px}}
@media print{{.tools{{display:none}} .scroll{{max-height:none;overflow:visible}} header{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}}}
</style></head><body>
<header><div class="tag">Digital forensic report · deleted browser history</div><h1>{tool} — Case {case_id}</h1>
<div class="meta"><span>Examiner <b>{examiner}</b></span><span>Browser <b>{browser}</b></span>
<span>Acquired <b>{acquired}</b></span><span>Report generated <b>{generated}</b></span></div>
<div class="meta">{account}<span>Profile <b>{profile}</b></span></div></header>
<main>
<div class="cards">
<div class="card del"><div class="n">{n_deleted}</div><div class="l">Deleted URLs recovered</div></div>
<div class="card"><div class="n">{n_high} / {n_med} / {n_low}</div><div class="l">High / medium / low confidence</div></div>
<div class="card live"><div class="n">{n_live}</div><div class="l">URLs in live history</div></div>
<div class="card"><div class="n">{n_search}</div><div class="l">Deleted search terms</div></div>
<div class="card"><div class="n">{n_cache}</div><div class="l">Cache entries parsed</div></div>
<div class="card"><div class="n">{n_files}</div><div class="l">Evidence files (hash-verified)</div></div>
</div>
<div class="key"><b>Key findings</b><ul>{key}</ul></div>
{case_section}
<h2>Recovered deleted URLs</h2>
<p class="sub">URLs present in browser artifacts but missing from the live History database. Confidence is High when the
record was carved from History itself or seen in two or more independent artifacts.</p>
<div class="scroll"><table><tr><th>Status</th><th>URL / title</th><th>First seen</th><th>Last seen</th><th>Recovered from</th></tr>
{deleted_rows}</table></div>

<h2>Recovered search terms</h2>
<table><tr><th>Term</th><th>Status</th><th>Time</th><th>Source</th></tr>{search_rows}</table>

<h2>Activity timeline</h2>
<div class="tools"><input id="q" placeholder="Filter timeline by URL, title or source…">
<button data-f="all" class="on">All ({n_timeline})</button><button data-f="Deleted">Deleted only</button><button data-f="Live">Live only</button></div>
<div class="scroll"><table id="tl"><tr><th>Time</th><th>Status</th><th>Source</th><th>URL / title</th><th>Details</th></tr>
{timeline_rows}</table></div>

<h2>Artifact analysis</h2>
<h3 style="font-size:14px">SQLite free-space carving</h3>
<table><tr><th>Database</th><th>Page size</th><th>Pages</th><th>Freelist pages</th><th>Free bytes scanned</th><th>Zero-filled</th>
<th>Journal pages / WAL frames</th><th>Deleted records</th><th>Assessment</th></tr>{carve_rows}</table>
<div class="grid2" style="margin-top:16px">
<div><h3 style="font-size:14px">Session files</h3><table><tr><th>File</th><th>Navigations</th><th>Status</th></tr>{sess_rows}</table></div>
<div><h3 style="font-size:14px">Disk cache: {cache_pages} pages; sub-resources by site</h3><table><tr><th>Site</th><th>Cached resources</th></tr>{site_rows}</table></div>
</div>
<h3 style="font-size:14px">Downloads (live history)</h3>
<table><tr><th>Started</th><th>Saved to</th><th>From page</th></tr>{dl_rows}</table>

<details><summary>Live history URLs ({n_live})</summary>
<div class="scroll" style="margin-top:8px"><table><tr><th>Status</th><th>URL / title</th><th>First seen</th><th>Last seen</th><th>Seen in</th></tr>{live_rows}</table></div></details>

<h2>Acquisition and integrity</h2>
<p>All {n_files} files were copied as raw bytes without opening them in SQLite. <b>{verified}</b> copies match the
source SHA-256 and <b>{unchanged}</b> sources hashed identically before and after copying. Notes: {notes}</p>
<details><summary>SHA-256 manifest</summary><div class="scroll" style="margin-top:8px">
<table><tr><th></th><th>File</th><th>Bytes</th><th>SHA-256</th></tr>{manifest_rows}</table></div></details>

<h2>Method and limitations</h2>
<div class="method"><ul>
<li><b>Acquisition:</b> read-only byte copy with SHA-256 before/after hashing; copies set read-only; chain-of-custody log written.</li>
<li><b>SQLite carving:</b> freelist pages, unallocated space, freeblocks (with header reconstruction), deleted index entries, rollback-journal pages and WAL frames are scanned for records matching each table's schema; rows identical to live rows are discarded.</li>
<li><b>Session files (SNSS):</b> navigation entries with URL, title, timestamp and transition type.</li>
<li><b>Disk cache:</b> simple-cache (macOS/Linux) and blockfile (Windows) entries with URL, HTTP status, fetch time and page title. Unallocated blockfile blocks are also checked for deleted entries (Chrome normally zero-fills them).</li>
<li><b>Limitations:</b> when an application enables secure_delete, carved recovery from that file is not possible. Clearing "Cached images and files" removes cache evidence. Encrypted session files need the user's Keychain key. A URL absent from history may also come from a page that was never recorded in history (for example a redirect), so medium and low confidence items should be corroborated.</li>
</ul></div>
<footer>Generated by {tool}. Exports in this folder: recovered_urls.csv, timeline.csv, findings.json.</footer>
</main>
<script>
const q=document.getElementById('q'),rows=[...document.querySelectorAll('#tl tr[data-status]')];let f='all';
function apply(){{const t=q.value.toLowerCase();rows.forEach(r=>{{const ok=(f==='all'||r.dataset.status===f)&&(!t||r.textContent.toLowerCase().includes(t));r.style.display=ok?'':'none';}});}}
q.addEventListener('input',apply);
document.querySelectorAll('.tools button').forEach(b=>b.addEventListener('click',()=>{{document.querySelectorAll('.tools button').forEach(x=>x.classList.remove('on'));b.classList.add('on');f=b.dataset.f;apply();}}));
</script></body></html>
"""
