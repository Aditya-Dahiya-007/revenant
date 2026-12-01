"""Measure the SQLite carver against known ground truth.

Builds a database with Chrome's real `urls` / `visits` schema, fills it with history,
deletes a known random subset, then runs the carver and reports how many deleted URLs
were recovered (recall) and how many recovered rows were not really deleted (false
positives). Runs twice: once with secure_delete OFF (SQLite default, used by many apps)
once with secure_delete ON (what Chrome does) to show the detector working, once in
WAL mode and once with a persistent rollback journal.

    python3 tools/validate_carver.py [--rows 400] [--delete 100] [--seed 7]
"""

import argparse
import os
import random
import shutil
import sqlite3
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from revenant.sqlite_carver import carve_database  # noqa: E402

SCHEMA = """
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,
  visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,
  last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL);
CREATE INDEX urls_url_index ON urls (url);
CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,
  visit_time INTEGER NOT NULL,from_visit INTEGER,transition INTEGER DEFAULT 0 NOT NULL,
  segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL);
"""

SITES = ["news.example.com", "mail.example.org", "shop.example.net", "forum.example.io",
         "wiki.example.edu", "video.example.tv", "bank.example.in", "travel.example.co"]
WORDS = ["report", "invoice", "flight", "how-to", "delete", "account", "photos", "transfer",
         "contract", "salary", "vpn", "upload", "leak", "draft", "meeting", "password"]


SCENARIOS = {
    "plain":   ("Rollback journal, secure_delete OFF (SQLite default)", False, "DELETE"),
    "secure":  ("Rollback journal, secure_delete ON (what Chrome does)", True, "DELETE"),
    "wal":     ("WAL mode, app still running (Safari/Firefox style)", False, "WAL"),
    "persist": ("secure_delete ON but journal left on disk (PERSIST)", True, "PERSIST"),
}


def build(folder, rows, delete, seed, secure, journal_mode):
    """Create the database, delete a random subset, and return (db_copy_path, deleted_urls).

    The evidence is copied while the connection is still open, as an examiner would find
    it on a running system (this matters for WAL and journal files)."""
    rnd = random.Random(seed)
    live_path = os.path.join(folder, "live", "History")
    os.makedirs(os.path.dirname(live_path))
    con = sqlite3.connect(live_path)
    con.execute(f"PRAGMA secure_delete={'ON' if secure else 'OFF'}")
    con.execute(f"PRAGMA journal_mode={journal_mode}")
    con.executescript(SCHEMA)
    t0 = 13440000000000000
    urls = []
    for i in range(rows):
        path_part = "/".join(rnd.choice(WORDS) for _ in range(rnd.randint(1, 4)))
        url = f"https://{rnd.choice(SITES)}/{path_part}?id={rnd.randint(1, 10**6)}"
        title = " ".join(rnd.choice(WORDS).title() for _ in range(rnd.randint(2, 8)))
        t = t0 + i * 37_000_000
        cur = con.execute("INSERT INTO urls(url,title,visit_count,typed_count,last_visit_time,hidden)"
                          " VALUES(?,?,?,?,?,0)", (url, title, rnd.randint(1, 9), rnd.randint(0, 2), t))
        con.execute("INSERT INTO visits(url,visit_time,from_visit,transition,segment_id,visit_duration)"
                    " VALUES(?,?,0,?,0,0)", (cur.lastrowid, t, 805306368))
        urls.append((cur.lastrowid, url))
    con.commit()
    if journal_mode == "WAL":
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    victims = rnd.sample(urls, delete)
    con.execute("BEGIN")
    for rid, _ in victims:
        con.execute("DELETE FROM urls WHERE id=?", (rid,))
        con.execute("DELETE FROM visits WHERE url=?", (rid,))
    con.commit()
    ev = os.path.join(folder, "evidence")
    os.makedirs(ev)
    for suffix in ("", "-journal", "-wal"):
        if os.path.exists(live_path + suffix):
            shutil.copyfile(live_path + suffix, os.path.join(ev, "History" + suffix))
    con.close()
    return os.path.join(ev, "History"), {u for _, u in victims}


def run(rows, delete, seed, scenario):
    label, secure, jmode = SCENARIOS[scenario]
    tmp = tempfile.mkdtemp(prefix="revenant_val_")
    db, deleted = build(tmp, rows, delete, seed, secure, jmode)
    res = carve_database(db, "History")
    got_rows = {r.values.get("url") for r in res.records if r.table == "urls" and r.values.get("url")}
    got_idx = {r.values.get("url") for r in res.records if r.table == "urls_url_index"}
    got = got_rows | got_idx
    tp = len(got & deleted)
    fp = len(got - deleted)
    visits = sum(1 for r in res.records if r.table == "visits")
    print(f"{label}")
    print(f"   recovered {tp}/{len(deleted)} deleted URLs ({100 * tp / len(deleted):.1f}% recall), "
          f"{fp} false positives, {visits} deleted visit rows")
    print(f"   from table rows: {len(got_rows & deleted)}, only from index entries: "
          f"{len((got_idx - got_rows) & deleted)}, journal pages: {res.journal_pages}, WAL frames: {res.wal_frames}")
    print(f"   detector: {res.verdict()}\n")
    return tp / len(deleted), fp


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=int, default=400)
    ap.add_argument("--delete", type=int, default=100)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    print(f"Carver validation: {a.rows} history rows, {a.delete} deleted at random (seed {a.seed})\n")
    for name in SCENARIOS:
        run(a.rows, a.delete, a.seed, name)
