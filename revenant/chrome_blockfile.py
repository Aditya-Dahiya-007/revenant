"""Parser for Chromium's "blockfile" disk cache (the format Chrome uses on Windows).

Layout of a blockfile cache folder (net/disk_cache/blockfile/disk_format.h):
    index        IndexHeader (368 bytes) + hash table of CacheAddr (4 bytes each)
    data_0       36-byte blocks: rankings (LRU) nodes
    data_1       256-byte blocks: entries (EntryStore) and small stream data
    data_2       1 KB blocks:  medium stream data
    data_3       4 KB blocks:  large stream data
    f_XXXXXX     "external" files for data larger than 16 KB

Every data_N file starts with an 8 KB BlockFileHeader whose allocation bitmap says which
blocks are in use. An entry (EntryStore, 256 bytes) holds the URL key, creation time and
the addresses of its streams: stream 0 = pickled HttpResponseInfo (times + headers),
stream 1 = response body.

Unallocated blocks are also checked for entries that still validate, which are reported
as deleted entries. In our tests (Chrome 158) Chrome zero-fills an entry's blocks when it
deletes it, so this rarely finds anything in practice. The check stays because older
builds, crashes and other Chromium browsers may leave the bytes behind.
"""

import os
import re
import struct

from .chrome_cache import _parse_response_info, finish_entry, new_entry
from .timeutil import webkit_to_dt

INDEX_MAGIC = 0xC103CAC3
BLOCK_MAGIC = 0xC104CAC3
BLOCK_HEADER_SIZE = 8192
INDEX_HEADER_SIZE = 368
ENTRY_SIZE = 256
KEY_OFFSET = 96          # key starts after 24 uint32 fields of EntryStore
MAX_INLINE_KEY = 4 * ENTRY_SIZE - KEY_OFFSET - 1
# CacheAddr file types -> block size
BLOCK_SIZES = {1: 36, 2: 256, 3: 1024, 4: 4096, 5: 8, 6: 104, 7: 48}
ENTRY_FMT = "<IIIiiiQiI4i4II"   # hash .. flags (76 bytes)
_KEY_RE = re.compile(r"^(\d+/\d+/)?(_dk_)?.*https?://")


class BlockCache:
    def __init__(self, folder):
        self.folder = folder
        self.files = {}
        for name in os.listdir(folder):
            m = re.fullmatch(r"data_(\d+)", name)
            if m:
                with open(os.path.join(folder, name), "rb") as f:
                    self.files[int(m.group(1))] = f.read()
        self.index_addrs = self._read_index()

    def _read_index(self):
        """Addresses referenced from the index hash table (the live entries)."""
        path = os.path.join(self.folder, "index")
        try:
            with open(path, "rb") as f:
                idx = f.read()
        except OSError:
            return set()
        if len(idx) < INDEX_HEADER_SIZE or struct.unpack_from("<I", idx, 0)[0] != INDEX_MAGIC:
            return set()
        table_len = struct.unpack_from("<i", idx, 28)[0]
        n = max(0, min(table_len, (len(idx) - INDEX_HEADER_SIZE) // 4))
        table = struct.unpack_from(f"<{n}I", idx, INDEX_HEADER_SIZE)
        live = set()
        for addr in table:
            # follow the collision chain through each entry's "next" field
            seen = 0
            while addr and addr not in live and seen < 1000:
                live.add(addr)
                raw = self.read(addr, ENTRY_SIZE)
                if not raw or len(raw) < 8:
                    break
                addr = struct.unpack_from("<I", raw, 4)[0]
                seen += 1
        return live

    def read(self, addr, size):
        """Read `size` bytes at a CacheAddr."""
        if not addr & 0x80000000 or size <= 0:
            return None
        ftype = (addr >> 28) & 7
        if ftype == 0:  # external file f_XXXXXX
            path = os.path.join(self.folder, f"f_{addr & 0x0FFFFFFF:06x}")
            try:
                with open(path, "rb") as f:
                    return f.read(size)
            except OSError:
                return None
        block = BLOCK_SIZES.get(ftype)
        data = self.files.get((addr >> 16) & 0xFF)
        if not block or data is None:
            return None
        nblocks = ((addr >> 24) & 3) + 1
        start = BLOCK_HEADER_SIZE + (addr & 0xFFFF) * block
        return data[start:start + min(size, nblocks * block)]

    def allocated(self, file_no, block_no):
        data = self.files.get(file_no)
        if data is None or len(data) < BLOCK_HEADER_SIZE:
            return False
        word = struct.unpack_from("<I", data, 80 + 4 * (block_no // 32))[0]
        return bool(word >> (block_no % 32) & 1)

    def entries(self):
        """Yield (block_no, EntryStore bytes, is_live) for every plausible entry in data_1."""
        data = self.files.get(1)
        if not data or struct.unpack_from("<I", data, 0)[0] != BLOCK_MAGIC:
            return
        if struct.unpack_from("<i", data, 12)[0] != ENTRY_SIZE:
            return
        nblocks = (len(data) - BLOCK_HEADER_SIZE) // ENTRY_SIZE
        live_blocks = {a & 0xFFFF for a in self.index_addrs
                       if (a >> 28) & 7 == 2 and (a >> 16) & 0xFF == 1}
        for b in range(nblocks):
            off = BLOCK_HEADER_SIZE + b * ENTRY_SIZE
            raw = data[off:off + 4 * ENTRY_SIZE]
            fields = struct.unpack_from(ENTRY_FMT, raw, 0)
            key_len, ctime = fields[7], fields[6]
            if not 0 < key_len < 64 * 1024 or webkit_to_dt(ctime) is None:
                continue
            if any(s < 0 for s in fields[9:13]):
                continue
            addr = 0xA0010000 | b  # initialized, BLOCK_256, file 1, block b
            # live = reachable from the index; if the index is unreadable, fall back to
            # the block allocation bitmap
            live = (b in live_blocks) if self.index_addrs else self.allocated(1, b)
            yield b, raw, live, addr


def _entry_key(cache, raw, key_len, long_key):
    if long_key:
        key = cache.read(long_key, key_len)
    elif key_len <= MAX_INLINE_KEY:
        key = raw[KEY_OFFSET:KEY_OFFSET + key_len]
    else:
        return None
    if not key or len(key) < key_len:
        return None
    try:
        text = key.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any(ord(c) < 32 for c in text) or not _KEY_RE.match(text):
        return None
    return text


def parse_blockfile_dir(cache_dir, keep_body=False):
    try:
        cache = BlockCache(cache_dir)
    except OSError:
        return []
    out = []
    for block_no, raw, live, _addr in cache.entries():
        (_h, _next, _rank, _reuse, _refetch, state, ctime, key_len, long_key,
         s0, s1, _s2, _s3, a0, a1, _a2, _a3, _flags) = struct.unpack_from(ENTRY_FMT, raw, 0)
        key = _entry_key(cache, raw, key_len, long_key)
        if not key:
            continue
        entry, subframe = new_entry(f"data_1 block {block_no}", key, s0 + s1)
        entry["file_created"] = webkit_to_dt(ctime)
        entry["deleted"] = not live
        entry["entry_state"] = {0: "normal", 1: "evicted", 2: "doomed"}.get(state, str(state))
        info = {"request_time": None, "response_time": None, "status": None, "headers": {}}
        body = b""
        hdr = cache.read(a0, s0) if s0 else None
        if hdr:
            try:
                info = _parse_response_info(hdr)
            except (struct.error, ValueError, IndexError):
                pass
        # For a deleted entry the stream blocks may already be reused; only trust the body
        # when the response headers still decode.
        if s1 and (live or info["status"]):
            body = cache.read(a1, s1) or b""
        finish_entry(entry, info, body, subframe, keep_body=keep_body)
        if entry["url"].startswith(("http://", "https://")):
            out.append(entry)
    return out
