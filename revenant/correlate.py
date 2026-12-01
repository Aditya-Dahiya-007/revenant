"""Combine every source into one picture of live and deleted browsing activity."""

import os
from collections import defaultdict
from urllib.parse import parse_qs, urlsplit, urlunsplit

from .chrome_cache import cache_format, parse_cache_dir
from .live_dbs import read_history, read_side_dbs
from .snss import parse_sessions
from .sqlite_carver import carve_database
from .timeutil import webkit_to_dt

IGNORED_SCHEMES = ("about:", "chrome:", "chrome-extension:", "chrome-untrusted:", "devtools:",
                   "data:", "blob:", "brave:", "edge:", "chrome-search:", "chrome-native:")
CARVE_DBS = ["History", "Favicons", "Top Sites", "Shortcuts", "Network Action Predictor"]
STRONG = {"History (carved row)", "History (carved visit)"}
MEDIUM = {"Session file", "Disk cache (page)", "Disk cache (deleted entry)", "History (carved index)", "Shortcuts",
          "Shortcuts (carved)", "History (carved search)"}
SEARCH_PARAMS = {
    "google.": "q", "bing.com": "q", "duckduckgo.com": "q", "search.yahoo.com": "p",
    "youtube.com": "search_query", "search.brave.com": "q", "yandex.": "text", "baidu.com": "wd",
    "ecosia.org": "q",
}
PRESET_TOP_SITES = ("chrome.google.com/webstore", "chromewebstore.google.com")
TIME_COLUMNS = ("last_visit_time", "visit_time", "last_access_time", "last_updated", "start_time")


def normalize(url):
    try:
        parts = urlsplit(url.strip())
        return urlunsplit((parts.scheme.lower(), (parts.netloc or "").lower(), parts.path or "/",
                           parts.query, ""))
    except ValueError:
        return url.strip()


def search_term(url):
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    for marker, param in SEARCH_PARAMS.items():
        if marker in host:
            vals = parse_qs(parts.query).get(param)
            if vals and vals[0].strip():
                return vals[0].strip()
    if "search" in (parts.path or "").lower() or "search" in host:
        for param in ("q", "query", "search", "s"):
            vals = parse_qs(parts.query).get(param)
            if vals and vals[0].strip():
                return vals[0].strip()
    return None


def _carved_url(values):
    for key in ("url", "page_url"):
        v = values.get(key)
        if isinstance(v, str) and "://" in v:
            return v
    for v in values.values():
        if isinstance(v, str) and v.startswith(("http://", "https://")):
            return v
    return None


def _carved_time(values):
    for c in TIME_COLUMNS:
        if c in values:
            dt = webkit_to_dt(values[c])
            if dt:
                return dt
    return None


def analyze(evidence_dir, log=print):
    profile = os.path.join(evidence_dir, "profile")
    cache_dir = os.path.join(evidence_dir, "cache")
    events = []          # every observation of a URL
    findings = {"carving": [], "session_files": [], "cache": {}, "searches": [], "downloads": []}

    def add(url, source, time=None, title=None, detail="", transition=""):
        if not url or url.startswith(IGNORED_SCHEMES):
            return
        events.append({"url": url, "key": normalize(url), "source": source, "time": time,
                       "title": title, "detail": detail, "transition": transition})

    # 1. Live history
    log("Reading live History ...")
    hist = read_history(os.path.join(profile, "History"))
    live_keys = {normalize(u["url"]) for u in hist["urls"] if u.get("url")}
    for v in hist["visits"]:
        add(v["url"], "History (live)", v["time"], v.get("title"), "visit", v.get("transition_name", ""))
    visited = {normalize(v["url"]) for v in hist["visits"] if v.get("url")}
    for u in hist["urls"]:
        if normalize(u["url"]) not in visited:
            add(u["url"], "History (live)", u["last_visit"], u.get("title"), "url row")
    for s in hist["searches"]:
        findings["searches"].append({"term": s["term"], "url": s.get("url"), "time": s.get("time"),
                                     "source": "History (live)", "deleted": False})
    findings["downloads"] = hist["downloads"]
    findings["live"] = hist

    # 2. Carve every SQLite database
    id_to_url = {u["id"]: u["url"] for u in hist["urls"]}
    for name in CARVE_DBS:
        path = os.path.join(profile, name)
        if not os.path.isfile(path):
            continue
        log(f"Carving {name} ...")
        res = carve_database(path, name)
        findings["carving"].append(res)
        if name == "History":
            for r in res.records:
                if r.table == "urls" and r.rowid is not None and _carved_url(r.values):
                    id_to_url.setdefault(r.rowid, _carved_url(r.values))
        for r in res.records:
            vals = r.values
            if name == "History" and r.table == "visits":
                url = id_to_url.get(vals.get("url"))
                add(url, "History (carved visit)", webkit_to_dt(vals.get("visit_time")), None,
                    f"deleted visit record, {r.source}")
                continue
            if name == "History" and r.table == "keyword_search_terms":
                term = vals.get("term") or vals.get("normalized_term")
                if term:
                    findings["searches"].append({"term": term, "url": id_to_url.get(vals.get("url_id")),
                                                 "time": None, "source": f"History (carved, {r.source})",
                                                 "deleted": True})
                continue
            url = _carved_url(vals)
            if not url:
                continue
            if name == "History":
                src = "History (carved index)" if r.table.endswith("_index") else "History (carved row)"
            else:
                src = f"{name} (carved)"
            add(url, src, _carved_time(vals), vals.get("title"), f"{r.table}, {r.source}")

    # 3. Session files
    log("Parsing session files ...")
    navs, files = parse_sessions(profile)
    findings["session_files"] = files
    for n in navs:
        add(n["url"], "Session file", n.get("time"), n.get("title"),
            f"{n['kind']}, {n['file']}", n.get("transition_name", ""))

    # 4. Disk cache
    log("Parsing disk cache ...")
    entries = parse_cache_dir(cache_dir)
    resources_by_site = defaultdict(int)
    for e in entries:
        if e["is_main_frame"]:
            src = "Disk cache (deleted entry)" if e.get("deleted") else "Disk cache (page)"
            add(e["url"], src, e["time"], e.get("title"),
                f"cache entry {e['file']}, HTTP {e.get('status')}")
        else:
            site = e.get("top_frame_site") or urlsplit(e["url"]).hostname
            resources_by_site[site] += 1
    findings["cache"] = {"entries": len(entries), "pages": sum(e["is_main_frame"] for e in entries),
                         "format": cache_format(cache_dir) or "none",
                         "deleted_entries": sum(1 for e in entries if e.get("deleted")),
                         "resources_by_site": dict(resources_by_site), "raw": entries}

    # 5. Secondary databases (live rows). Top Sites ships with preset entries (e.g. the
    # Web Store) that were never visited, so those are skipped.
    for s in read_side_dbs(profile):
        if s["source"] == "Top Sites" and any(d in s["url"] for d in PRESET_TOP_SITES):
            continue
        add(s["url"], s["source"], s["time"], s["title"], s["detail"])

    # ---- group by URL
    groups = defaultdict(list)
    for ev in events:
        groups[ev["key"]].append(ev)
    urls = []
    for key, evs in groups.items():
        sources = sorted({e["source"] for e in evs})
        times = sorted(e["time"] for e in evs if e["time"])
        titles = [e["title"] for e in evs if e["title"]]
        live = key in live_keys
        status = "Live" if live else "Deleted"
        conf = None
        if not live:
            independent = {s.split(" (")[0] for s in sources}
            if set(sources) & STRONG or len(independent) >= 2:
                conf = "High"
            elif set(sources) & MEDIUM:
                conf = "Medium"
            else:
                conf = "Low"
        urls.append({
            "url": evs[0]["url"], "key": key, "status": status, "confidence": conf,
            "title": max(titles, key=len) if titles else "", "sources": sources,
            "first_seen": times[0] if times else None, "last_seen": times[-1] if times else None,
            "observations": len(evs),
            "transitions": sorted({e["transition"] for e in evs if e["transition"]}),
        })
        if not live:
            for e in evs:
                e["status"] = "Deleted"
        else:
            for e in evs:
                e["status"] = "Live"

    # searches hidden inside recovered URLs
    seen_terms = {(s["term"], s.get("url")) for s in findings["searches"]}
    for u in urls:
        term = search_term(u["url"])
        if term and (term, u["url"]) not in seen_terms:
            findings["searches"].append({"term": term, "url": u["url"], "time": u["last_seen"],
                                         "source": ", ".join(u["sources"]),
                                         "deleted": u["status"] == "Deleted"})

    order = {"High": 0, "Medium": 1, "Low": 2, None: 3}
    urls.sort(key=lambda u: (u["status"] != "Deleted", order[u["confidence"]],
                             -(u["last_seen"].timestamp() if u["last_seen"] else 0)))
    timeline = sorted([e for e in events if e["time"]], key=lambda e: e["time"])
    findings["urls"] = urls
    findings["timeline"] = timeline
    findings["undated"] = [e for e in events if not e["time"]]
    return findings
