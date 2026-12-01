"""SQLite deleted-record carver, written from the file format specification.

When SQLite deletes a row it usually does not erase the bytes. The record can survive in:
  * freelist pages     - whole pages released back to the database
  * unallocated space  - the gap between a page's cell-pointer array and its cell area
  * freeblocks         - holes left inside a page's cell area (first 4 bytes overwritten)
  * rollback journal   - copies of pages taken before a change (Chrome's History-journal)
  * WAL frames         - older versions of pages in a -wal file (Safari, Firefox)

This module reads the raw database bytes (it never asks SQLite) and scans those regions
for byte sequences that form a valid SQLite record whose shape matches one of the
database's tables. Matches that are identical to a live row are discarded, so what is
left are records that no longer exist in the live database.

It also measures how much of the free space is zero-filled, which reveals when the
application enabled SQLite's secure_delete (deleted content overwritten with zeros).
"""

import os
import re
import sqlite3
import struct
from dataclasses import dataclass, field

from .live_dbs import sqlite_uri

SQLITE_MAGIC = b"SQLite format 3\x00"
JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")
WAL_MAGICS = (0x377F0682, 0x377F0683)


# ---------------------------------------------------------------- record primitives

def read_varint(buf, off, end):
    """Decode an SQLite varint. Returns (value, new_offset) or (None, off)."""
    value = 0
    for i in range(8):
        if off + i >= end:
            return None, off
        b = buf[off + i]
        value = (value << 7) | (b & 0x7F)
        if b < 0x80:
            return value, off + i + 1
    if off + 8 >= end:
        return None, off
    return (value << 8) | buf[off + 8], off + 9


_FIXED = {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 7: 8, 8: 0, 9: 0}


def serial_size(t):
    if t in _FIXED:
        return _FIXED[t]
    if t >= 12:
        return (t - 12) // 2 if t % 2 == 0 else (t - 13) // 2
    return None  # 10 and 11 are reserved


def decode_value(t, raw, encoding):
    if t == 0:
        return None
    if 1 <= t <= 6:
        return int.from_bytes(raw, "big", signed=True)
    if t == 7:
        return struct.unpack(">d", raw)[0]
    if t == 8:
        return 0
    if t == 9:
        return 1
    if t % 2 == 0:
        return bytes(raw)
    return raw.decode(encoding)  # strict: invalid text means it is not a real record


# ---------------------------------------------------------------- table signatures

@dataclass
class TableSig:
    name: str
    columns: list
    kinds: list           # per column: int / real / text / blob / any / ipk
    min_cols: int = 1
    has_text: bool = False
    index_of: str = None  # set for index signatures: the table the index belongs to

    def allowed(self, i, t):
        if t in (10, 11):
            return False
        k = self.kinds[i]
        if k == "ipk":
            return t == 0
        if k == "int":
            return t <= 6 or t in (8, 9)
        if k == "real":
            return t <= 9
        if k == "text":
            return t == 0 or (t >= 13 and t % 2 == 1) or t <= 9
        return True


def _kind(decl):
    d = (decl or "").upper()
    if "INT" in d:
        return "int"
    if any(x in d for x in ("CHAR", "CLOB", "TEXT")):
        return "text"
    if "BLOB" in d or d == "":
        return "blob"
    if any(x in d for x in ("REAL", "FLOA", "DOUB")):
        return "real"
    return "any"


def table_signatures(conn):
    sigs = []
    for name, sql in conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table'"):
        if not sql or name.startswith("sqlite_"):
            continue
        up = sql.upper()
        if up.startswith("CREATE VIRTUAL") or "WITHOUT ROWID" in up:
            continue
        info = list(conn.execute(f'PRAGMA table_info("{name}")'))
        if not info:
            continue
        pks = [r for r in info if r[5]]
        kinds = []
        for r in info:
            if len(pks) == 1 and r[5] and (r[2] or "").upper() == "INTEGER":
                kinds.append("ipk")
            else:
                kinds.append(_kind(r[2]))
        cols = [r[1] for r in info]
        sig = TableSig(name, cols, kinds)
        # Rows written before an ALTER TABLE ADD COLUMN carry fewer columns.
        sig.min_cols = max(2, len(cols) - 3) if len(cols) > 2 else len(cols)
        sig.has_text = "text" in kinds
        sigs.append(sig)

    # Index records: [indexed columns..., rowid]. A deleted URL often survives in the
    # index (urls_url_index) after its table row has been overwritten.
    by_table = {s.name: s for s in sigs}
    for name, tbl, sql in conn.execute("SELECT name, tbl_name, sql FROM sqlite_master WHERE type='index'"):
        if not sql or tbl not in by_table:
            continue
        cols = [r[2] for r in conn.execute(f'PRAGMA index_info("{name}")')]
        if not cols or None in cols:
            continue
        t = by_table[tbl]
        kinds = [t.kinds[t.columns.index(c)] if c in t.columns else "any" for c in cols]
        kinds = ["int" if k == "ipk" else k for k in kinds]
        if "text" not in kinds:
            continue  # numeric-only index entries are too ambiguous to carve reliably
        sig = TableSig(name, cols + ["_rowid"], kinds + ["int"], min_cols=len(cols) + 1,
                       has_text=True, index_of=tbl)
        sigs.append(sig)
    return sigs


# ---------------------------------------------------------------- carving result

@dataclass
class CarvedRecord:
    database: str
    table: str
    values: dict
    rowid: object
    source: str
    offset: int
    raw_len: int


@dataclass
class DBCarveResult:
    database: str
    page_size: int = 0
    page_count: int = 0
    freelist_count: int = 0
    journal_mode_hint: str = ""
    free_bytes: int = 0
    free_nonzero_bytes: int = 0
    regions_scanned: int = 0
    journal_pages: int = 0
    wal_frames: int = 0
    records: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @property
    def zero_ratio(self):
        return 1.0 - (self.free_nonzero_bytes / self.free_bytes) if self.free_bytes else None

    @property
    def secure_delete_suspected(self):
        # Free space exists but almost all of it is zeros. A few percent stays non-zero
        # even with secure_delete (freeblock headers, stale page headers).
        return self.free_bytes >= 4096 and (self.zero_ratio or 0) > 0.93

    def verdict(self):
        if self.free_bytes == 0:
            return "No free space in the file to examine."
        if self.secure_delete_suspected:
            return ("Free space is zero-filled: secure_delete appears to be ON. "
                    "Deleted records in this file were overwritten.")
        return f"Free space contains residual data ({100 * (1 - self.zero_ratio):.1f}% non-zero)."


# ---------------------------------------------------------------- the carver

class SQLiteCarver:
    def __init__(self, db_path, label=None):
        self.path = db_path
        self.label = label or db_path
        with open(db_path, "rb") as f:
            self.data = f.read()
        if not self.data.startswith(SQLITE_MAGIC):
            raise ValueError("not an SQLite database")
        h = self.data
        ps = struct.unpack_from(">H", h, 16)[0]
        self.page_size = 65536 if ps == 1 else ps
        self.reserved = h[20]
        self.usable = self.page_size - self.reserved
        self.page_count = len(h) // self.page_size
        self.freelist_trunk = struct.unpack_from(">I", h, 32)[0]
        self.freelist_count = struct.unpack_from(">I", h, 36)[0]
        enc = struct.unpack_from(">I", h, 56)[0]
        self.encoding = {2: "utf-16-le", 3: "utf-16-be"}.get(enc, "utf-8")
        self.write_version = h[18]
        conn = sqlite3.connect(sqlite_uri(db_path, "mode=ro&immutable=1"), uri=True)
        try:
            self.sigs = table_signatures(conn)
            self.roots = {r[0]: (r[1], r[2]) for r in conn.execute(
                "SELECT name, rootpage, type FROM sqlite_master WHERE rootpage > 0")}
        finally:
            conn.close()
        self.sig_by_name = {s.name: s for s in self.sigs}
        # The live state of a WAL database is main file + WAL. Read it through a
        # throwaway copy so the evidence copy is never modified.
        from .live_dbs import ReadOnlyDB
        with ReadOnlyDB(db_path) as db:
            self.live = self._live_rows(db.conn)
        wal = db_path + "-wal"
        self.has_wal = os.path.exists(wal) and os.path.getsize(wal) > 0

    # -- helpers

    def page(self, n):
        start = (n - 1) * self.page_size
        return start, self.data[start:start + self.page_size]

    def _live_rows(self, conn):
        live = {}
        for sig in self.sigs:
            keyed = [c for c, k in zip(sig.columns, sig.kinds) if k != "ipk"]
            if not keyed:
                continue
            if sig.index_of:
                cols = ", ".join(f'"{c}"' for c in sig.columns[:-1]) + ", rowid"
                src = sig.index_of
            else:
                cols = ", ".join(f'"{c}"' for c in keyed)
                src = sig.name
            try:
                live[sig.name] = {tuple(r) for r in conn.execute(f'SELECT {cols} FROM "{src}"')}
            except sqlite3.Error:
                live[sig.name] = set()
        return live

    def _is_live(self, sig, values):
        key = tuple(values[c] for c, k in zip(sig.columns, sig.kinds) if k != "ipk")
        return key in self.live.get(sig.name, ())

    def freelist_pages(self):
        trunks, leaves, seen = [], [], set()
        t = self.freelist_trunk
        while t and t not in seen and t <= self.page_count:
            seen.add(t)
            trunks.append(t)
            off, _ = self.page(t)
            nxt, count = struct.unpack_from(">II", self.data, off)
            count = min(count, (self.usable // 4) - 2)
            for i in range(count):
                leaf = struct.unpack_from(">I", self.data, off + 8 + 4 * i)[0]
                if 0 < leaf <= self.page_count:
                    leaves.append(leaf)
            t = nxt
        return trunks, leaves

    def btree_pages(self):
        """Map every page reachable from sqlite_master to the table/index that owns it."""
        owner = {}

        def walk(pg, name, depth=0):
            if pg in owner or pg < 1 or pg > self.page_count or depth > 64:
                return
            owner[pg] = name
            off, _ = self.page(pg)
            h = off + (100 if pg == 1 else 0)
            ptype = self.data[h]
            if ptype not in (2, 5):
                return
            ncells = struct.unpack_from(">H", self.data, h + 3)[0]
            right = struct.unpack_from(">I", self.data, h + 8)[0]
            for i in range(ncells):
                cptr = struct.unpack_from(">H", self.data, h + 12 + 2 * i)[0]
                child = struct.unpack_from(">I", self.data, off + cptr)[0]
                walk(child, name, depth + 1)
            walk(right, name, depth + 1)

        walk(1, "sqlite_master")
        for name, (root, _typ) in self.roots.items():
            walk(root, name)
        return owner

    def page_free_regions(self, pg, buf=None, off=None):
        """Unallocated space and freeblocks of one b-tree page, as absolute (start, end).

        By default reads page `pg` of the database; pass buf/off to examine a page image
        held elsewhere (a journal or WAL copy).
        """
        if buf is None:
            buf = self.data
            off, _ = self.page(pg)
        h = off + (100 if pg == 1 else 0)
        ptype = buf[h]
        if ptype not in (2, 5, 10, 13):
            return []
        first_fb, ncells, content = struct.unpack_from(">HHH", buf, h + 1)
        content = content or 65536
        hdr = 8 if ptype in (10, 13) else 12
        regions = []
        ptr_end = h + hdr + 2 * ncells
        if ptr_end > off + self.page_size:
            return []
        if off + content > ptr_end:
            regions.append(("unallocated", ptr_end, min(off + content, off + self.usable)))
        fb, seen = first_fb, set()
        while fb and fb not in seen and fb < self.usable:
            seen.add(fb)
            nxt, size = struct.unpack_from(">HH", buf, off + fb)
            if size < 4 or fb + size > self.usable:
                break
            regions.append(("freeblock", off + fb, off + fb + size))
            fb = nxt
        return regions

    def carve_page_image(self, buf, off, pgno, label):
        """Recover records from a historical copy of a page (journal or WAL).

        Allocated cells are parsed exactly through the cell-pointer array, so a record is
        accepted only if its length matches the cell's payload length. Free regions of the
        page image are then signature-scanned like a live page.
        """
        found = []
        h = off + (100 if pgno == 1 else 0)
        ptype = buf[h]
        owner = self._owner.get(pgno)
        first = [self.sig_by_name[owner]] if owner in self.sig_by_name else []
        if owner is not None and not first:
            return found  # page belongs to an internal index/table we do not model
        if ptype in (10, 13):
            ncells = struct.unpack_from(">H", buf, h + 3)[0]
            is_table = ptype == 13
            cand = first or [x for x in self.sigs if (x.index_of is None) == is_table]
            for i in range(ncells):
                ptr = struct.unpack_from(">H", buf, h + 8 + 2 * i)[0]
                if ptr < 8 or ptr >= self.usable:
                    continue
                c = off + ptr
                end_page = off + self.usable
                pl, q = read_varint(buf, c, end_page)
                if pl is None:
                    continue
                rowid = None
                if is_table:
                    rowid, q = read_varint(buf, q, end_page)
                    if rowid is None:
                        continue
                if q + pl > end_page:
                    continue  # payload spills to overflow pages; skip
                for sig in cand:
                    m = self._match(buf, q, q + pl, sig)
                    if m and m[1] == pl:
                        values = m[0]
                        for col, k in zip(sig.columns, sig.kinds):
                            if k == "ipk":
                                values[col] = rowid
                        rid = values.get("_rowid") if sig.index_of else rowid
                        found.append(CarvedRecord(self.label, sig.name, values, rid,
                                                  f"{label}, cell {i}", c, pl))
                        break
            for kind, s, e in self.page_free_regions(pgno, buf, off):
                found += self.scan(buf, s, e, first or self.sigs, f"{label}, {kind}", lo=s)
        elif ptype in (2, 5):
            pass  # interior pages hold no row data
        else:  # page was free or overflow at the time: no structure to rely on
            found += self.scan(buf, off, off + self.usable, self.sigs, label)
        return found

    # -- record matching

    def _match(self, buf, o, end, sig):
        hl, p = read_varint(buf, o, end)
        ncols = len(sig.columns)
        if hl is None or hl < 2 or hl > 9 * ncols + 2:
            return None
        hend = o + hl
        if hend > end:
            return None
        types = []
        while p < hend:
            t, p = read_varint(buf, p, hend)
            if t is None:
                return None
            if len(types) >= ncols or not sig.allowed(len(types), t):
                return None
            types.append(t)
        if p != hend or len(types) < sig.min_cols:
            return None
        body = hend
        values = {}
        try:
            for i, t in enumerate(types):
                n = serial_size(t)
                raw = buf[body:body + n]
                if len(raw) != n:
                    return None
                values[sig.columns[i]] = decode_value(t, raw, self.encoding)
                body += n
        except (UnicodeDecodeError, struct.error):
            return None
        if body > end:
            return None
        for c in sig.columns[len(types):]:
            values[c] = None
        # Reject noise: need some real content.
        texts = [v for v in values.values() if isinstance(v, str) and v]
        if sig.has_text and not texts:
            return None
        if sig.index_of and min(len(v) for v in texts) < 4:
            return None
        if not sig.has_text and len(types) != ncols:
            return None
        if all(v in (None, 0) for v in values.values()):
            return None
        for v in texts:
            if any(ord(ch) < 9 or 13 < ord(ch) < 32 for ch in v):
                return None
        return values, body - o

    def _match_headless(self, buf, q, end, sig):
        """Match a record whose header-length byte was overwritten.

        Turning a deleted cell into a freeblock overwrites its first 4 bytes (payload
        length, rowid and often the header-length byte). If the serial types survive we
        can still rebuild the record by trying each plausible column count.
        """
        ncols = len(sig.columns)
        for n in range(ncols, sig.min_cols - 1, -1):
            p, types = q, []
            ok = True
            for i in range(n):
                t, p2 = read_varint(buf, p, end)
                if t is None or not sig.allowed(i, t):
                    ok = False
                    break
                types.append(t)
                p = p2
            if not ok:
                continue
            hl = 1 + (p - q)
            fake = bytes([hl]) + bytes(buf[q:p])
            body_len = sum(serial_size(t) for t in types)
            if p + body_len > end:
                continue
            m = self._match(fake + bytes(buf[p:p + body_len]), 0, len(fake) + body_len, sig)
            if m:
                return m[0], (p + body_len) - q
        return None

    def _recover_rowid(self, buf, o, reclen, lo):
        """Look just before a record header for its payload-length and rowid varints."""
        for start in range(max(lo, o - 18), o):
            pl, q = read_varint(buf, start, o)
            if pl != reclen:
                continue
            rid, q2 = read_varint(buf, q, o)
            if rid is not None and q2 == o:
                return rid
        return None

    def scan(self, buf, start, end, sigs, source, base=0, lo=None):
        found = []
        min_hl = min((s.min_cols + 1 for s in sigs), default=2)
        o = start
        lo = start if lo is None else lo
        while o < end:
            b = buf[o]
            if b < min_hl:
                o += 1
                continue
            best = None
            for sig in sigs:
                m = self._match(buf, o, end, sig)
                if m and (best is None or m[1] > best[1][1]):
                    best = (sig, m)
            if best:
                sig, (values, reclen) = best
                if sig.index_of:
                    rowid = values.get("_rowid")
                else:
                    rowid = self._recover_rowid(buf, o, reclen, lo)
                for c, k in zip(sig.columns, sig.kinds):
                    if k == "ipk" and rowid is not None:
                        values[c] = rowid
                found.append(CarvedRecord(self.label, sig.name, values, rowid, source, base + o, reclen))
                o += reclen
            else:
                o += 1
        return found

    # -- driver

    def carve(self, journal_path=None, wal_path=None):
        res = DBCarveResult(self.label, self.page_size, self.page_count, self.freelist_count)
        sigs = self.sigs
        owner = self._owner = self.btree_pages()
        trunks, leaves = self.freelist_pages()
        raw = []

        def account(s, e):
            seg = self.data[s:e]
            res.free_bytes += len(seg)
            res.free_nonzero_bytes += len(seg) - seg.count(0)
            res.regions_scanned += 1

        for pg in leaves:
            off, _ = self.page(pg)
            account(off, off + self.usable)
            raw += self.scan(self.data, off, off + self.usable, sigs, f"freelist page {pg}")
        for pg in trunks:
            off, _ = self.page(pg)
            count = min(struct.unpack_from(">I", self.data, off + 4)[0], self.usable // 4 - 2)
            s = off + 8 + 4 * count
            account(s, off + self.usable)
            raw += self.scan(self.data, s, off + self.usable, sigs, f"freelist trunk page {pg}")
        for pg, name in owner.items():
            sig = self.sig_by_name.get(name)
            if sig is None:
                continue  # index or internal page
            for kind, s, e in self.page_free_regions(pg):
                account(s, e)
                if kind == "freeblock" and not sig.index_of:
                    for q in (s + 3, s + 4):
                        m = self._match_headless(self.data, q, e, sig)
                        if m:
                            raw.append(CarvedRecord(self.label, sig.name, m[0], None,
                                                    f"freeblock in page {pg} ({name}), header rebuilt",
                                                    q, m[1]))
                            break
                raw += self.scan(self.data, s, e, [sig] + [x for x in sigs if x is not sig],
                                 f"{kind} in page {pg} ({name})", lo=s)

        if self.has_wal:
            # Rows still allocated in the main file may already be deleted in the WAL.
            for pg, name in owner.items():
                if name in self.sig_by_name:
                    off, _ = self.page(pg)
                    raw += self.carve_page_image(self.data, off, pg, f"main-file page {pg} (pre-WAL state)")
        if journal_path:
            raw += self._carve_journal(journal_path, res)
        if wal_path:
            raw += self._carve_wal(wal_path, res)

        seen = set()
        for rec in raw:
            sig = self.sig_by_name[rec.table]
            if self._is_live(sig, rec.values):
                continue
            key = (rec.table, tuple(str(rec.values[c]) for c in sig.columns if sig.kinds[sig.columns.index(c)] != "ipk"))
            if key in seen:
                continue
            seen.add(key)
            res.records.append(rec)
        return res

    def _carve_journal(self, path, res):
        try:
            with open(path, "rb") as f:
                j = f.read()
        except OSError:
            return []
        if len(j) < 28:
            return []
        out = []
        if j[:8] == JOURNAL_MAGIC:
            sector = struct.unpack_from(">I", j, 20)[0] or 512
            psize = struct.unpack_from(">I", j, 24)[0] or self.page_size
            off = sector
        else:  # header zeroed (PERSIST mode) - assume defaults
            psize, off = self.page_size, 512
        n = 0
        while off + 4 + psize <= len(j):
            pgno = struct.unpack_from(">I", j, off)[0]
            img = j[off + 4: off + 4 + psize]
            if pgno and img.count(0) < len(img):
                n += 1
                out += self.carve_page_image(j, off + 4, pgno, f"journal copy of page {pgno}")
            off += 4 + psize + 4
        res.journal_pages = n
        return out

    def _carve_wal(self, path, res):
        try:
            with open(path, "rb") as f:
                w = f.read()
        except OSError:
            return []
        if len(w) < 32 or struct.unpack_from(">I", w, 0)[0] not in WAL_MAGICS:
            return []
        psize = struct.unpack_from(">I", w, 8)[0] or self.page_size
        out, off, n = [], 32, 0
        while off + 24 + psize <= len(w):
            pgno = struct.unpack_from(">I", w, off)[0]
            n += 1
            out += self.carve_page_image(w, off + 24, pgno, f"WAL frame {n} (page {pgno})")
            off += 24 + psize
        res.wal_frames = n
        return out


def carve_database(db_path, label=None):
    """Carve one database plus its journal / WAL siblings if present."""
    try:
        carver = SQLiteCarver(db_path, label)
    except (ValueError, sqlite3.Error, OSError) as e:
        r = DBCarveResult(label or db_path)
        r.errors.append(str(e))
        return r
    journal = db_path + "-journal"
    wal = db_path + "-wal"
    return carver.carve(journal if os.path.exists(journal) else None,
                        wal if os.path.exists(wal) else None)


_URL_RE = re.compile(rb"https?://[\x21-\x7e]{4,2000}")


def strings_urls(data):
    """Last-resort carving: printable URLs in a byte buffer."""
    return {m.group(0).decode("ascii", "replace") for m in _URL_RE.finditer(data)}
