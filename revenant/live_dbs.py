"""Read live (not deleted) records from the copied SQLite databases.

Databases are opened with mode=ro&immutable=1, so SQLite never writes to them and never
touches journal or WAL files. Rollback-journal databases (what Chrome uses) read correctly
this way. For a WAL database we first make a throwaway working copy so SQLite can apply
the WAL there without touching the evidence copy.
"""

import os
import shutil
import sqlite3
import tempfile
from urllib.parse import quote

from .timeutil import webkit_to_dt

TRANSITIONS = {
    0: "LINK", 1: "TYPED", 2: "AUTO_BOOKMARK", 3: "AUTO_SUBFRAME", 4: "MANUAL_SUBFRAME",
    5: "GENERATED", 6: "AUTO_TOPLEVEL", 7: "FORM_SUBMIT", 8: "RELOAD", 9: "KEYWORD",
    10: "KEYWORD_GENERATED",
}


def transition_name(value):
    try:
        return TRANSITIONS.get(int(value) & 0xFF, str(int(value) & 0xFF))
    except (TypeError, ValueError):
        return ""


def sqlite_uri(path, params):
    """file: URI for sqlite3 that also works for Windows paths (C:\\...)."""
    path = os.path.abspath(path)
    if os.name == "nt" or (len(path) > 1 and path[1] == ":"):
        return "file:///" + quote(path.replace("\\", "/"), safe="/:") + "?" + params
    return "file:" + quote(path) + "?" + params


class ReadOnlyDB:
    """Context manager that opens an evidence database without modifying anything."""

    def __init__(self, path):
        self.path = path
        self._tmp = None
        self.conn = None

    def __enter__(self):
        target = self.path
        if os.path.exists(self.path + "-wal") and os.path.getsize(self.path + "-wal") > 0:
            self._tmp = tempfile.mkdtemp(prefix="revenant_")
            target = os.path.join(self._tmp, "work.db")
            shutil.copyfile(self.path, target)
            shutil.copyfile(self.path + "-wal", target + "-wal")
            self.conn = sqlite3.connect(sqlite_uri(target, "mode=ro"), uri=True)
        else:
            self.conn = sqlite3.connect(sqlite_uri(target, "mode=ro&immutable=1"), uri=True)
        self.conn.row_factory = sqlite3.Row
        return self

    def __exit__(self, *exc):
        if self.conn:
            self.conn.close()
        if self._tmp:
            shutil.rmtree(self._tmp, ignore_errors=True)

    def tables(self):
        return {r[0] for r in self.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def columns(self, table):
        return [r[1] for r in self.conn.execute(f'PRAGMA table_info("{table}")')]

    def query(self, sql, args=()):
        try:
            return [dict(r) for r in self.conn.execute(sql, args)]
        except sqlite3.Error:
            return []


def is_sqlite(path):
    try:
        with open(path, "rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def read_history(path):
    """Live URLs, visits, search terms and downloads from a Chromium History database."""
    out = {"urls": [], "visits": [], "searches": [], "downloads": []}
    if not is_sqlite(path):
        return out
    with ReadOnlyDB(path) as db:
        tables = db.tables()
        if "urls" in tables:
            for r in db.query("SELECT id, url, title, visit_count, typed_count, last_visit_time, hidden FROM urls"):
                r["last_visit"] = webkit_to_dt(r.pop("last_visit_time"))
                out["urls"].append(r)
        if "visits" in tables and "urls" in tables:
            for r in db.query(
                "SELECT v.id, v.url AS url_id, u.url, u.title, v.visit_time, v.transition, v.visit_duration "
                "FROM visits v LEFT JOIN urls u ON u.id = v.url ORDER BY v.visit_time"
            ):
                r["time"] = webkit_to_dt(r.pop("visit_time"))
                r["transition_name"] = transition_name(r.get("transition"))
                out["visits"].append(r)
        if "keyword_search_terms" in tables:
            out["searches"] = db.query(
                "SELECT k.term, k.url_id, u.url, u.last_visit_time FROM keyword_search_terms k "
                "LEFT JOIN urls u ON u.id = k.url_id"
            )
            for r in out["searches"]:
                r["time"] = webkit_to_dt(r.pop("last_visit_time"))
        if "downloads" in tables:
            cols = set(db.columns("downloads"))
            tab = "tab_url" if "tab_url" in cols else "NULL"
            for r in db.query(f"SELECT id, target_path, {tab} AS tab_url, start_time, total_bytes FROM downloads"):
                r["time"] = webkit_to_dt(r.pop("start_time"))
                out["downloads"].append(r)
    return out


def read_side_dbs(profile_dir):
    """URLs stored in Chrome's secondary databases. Returns a list of evidence dicts."""
    found = []

    def add(source, url, title=None, time=None, detail=""):
        if url:
            found.append({"source": source, "url": url, "title": title, "time": time, "detail": detail})

    p = os.path.join(profile_dir, "Top Sites")
    if is_sqlite(p):
        with ReadOnlyDB(p) as db:
            if "top_sites" in db.tables():
                for r in db.query("SELECT url, title, url_rank FROM top_sites"):
                    add("Top Sites", r["url"], r["title"], None, f"rank {r['url_rank']}")

    p = os.path.join(profile_dir, "Favicons")
    if is_sqlite(p):
        with ReadOnlyDB(p) as db:
            if "icon_mapping" in db.tables():
                rows = db.query(
                    "SELECT m.page_url, MAX(b.last_updated) AS t FROM icon_mapping m "
                    "LEFT JOIN favicon_bitmaps b ON b.icon_id = m.icon_id GROUP BY m.page_url"
                ) or db.query("SELECT page_url, NULL AS t FROM icon_mapping")
                for r in rows:
                    add("Favicons", r["page_url"], None, webkit_to_dt(r.get("t")), "icon mapping")

    p = os.path.join(profile_dir, "Shortcuts")
    if is_sqlite(p):
        with ReadOnlyDB(p) as db:
            if "omni_box_shortcuts" in db.tables():
                for r in db.query("SELECT text, url, contents, last_access_time FROM omni_box_shortcuts"):
                    add("Shortcuts", r["url"], r["contents"], webkit_to_dt(r["last_access_time"]),
                        f"typed in address bar: \"{r['text']}\"")

    p = os.path.join(profile_dir, "Network Action Predictor")
    if is_sqlite(p):
        with ReadOnlyDB(p) as db:
            if "network_action_predictor" in db.tables():
                for r in db.query("SELECT user_text, url, number_of_hits FROM network_action_predictor"):
                    add("Predictor", r["url"], None, None,
                        f"typed \"{r['user_text']}\" ({r['number_of_hits']} hits)")
    return found
