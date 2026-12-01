"""Parser for Chromium's "simple" disk cache (the format used on macOS and Linux).

Chrome on Windows uses the older "blockfile" format instead; see chrome_blockfile.py.

Each cache entry file (<hash>_0) is laid out as:
    SimpleFileHeader  magic(8) version(4) key_length(4) key_hash(4) padding(4)
    key               e.g. "1/0/_dk_https://site.com https://site.com https://site.com/page"
    stream 1          the response body, as received (may be gzip / br compressed)
    EOF record        magic(8) flags(4) crc32(4) stream_size(4) padding(4)
    stream 0          pickled HttpResponseInfo: request/response times + HTTP headers
    [sha256 of key]   32 bytes, present when flag 2 is set
    EOF record        for stream 0

Clearing browsing history does not clear the cache unless "Cached images and files" is
also ticked, and deleting single history entries never touches it, so the cache keeps a
record of visited pages - often including their full HTML, title and fetch time.
"""

import html
import os
import re
import struct
import zlib
from urllib.parse import urlsplit

from .timeutil import unix_to_dt, webkit_to_dt

SIMPLE_MAGIC = 0xFCFB6D1BA7725C30
EOF_MAGIC = 0xF4FA6F45970D41D8
EOF_SIZE = 24
FLAG_HAS_KEY_SHA256 = 2

try:  # optional, only needed to read titles from brotli-compressed pages
    import brotli
except ImportError:  # pragma: no cover
    brotli = None

_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)


def _site(url):
    try:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.hostname}" if parts.hostname else ""
    except ValueError:
        return ""


def _same_site(url, site):
    """True if url belongs to site, where site is scheme://registrable-domain."""
    try:
        u, t = urlsplit(url), urlsplit(site)
    except ValueError:
        return False
    host, top = (u.hostname or ""), (t.hostname or "")
    return bool(top) and u.scheme == t.scheme and (host == top or host.endswith("." + top))


def _parse_key(key):
    """Return (url, top_frame_site, frame_site, is_subframe).

    Keys look like "1/0/_dk_<top-frame site> <frame site> <url>". Chrome adds "s_"
    after "_dk_" for documents loaded inside an iframe.
    """
    tokens = key.split(" ")
    url = tokens[-1]
    top = frame = None
    subframe = False
    first = tokens[0]
    if "_dk_" in first:
        first = first.split("_dk_", 1)[1]
        if first.startswith("s_"):
            subframe, first = True, first[2:]
    elif re.match(r"^\d+/\d+/", first):
        first = re.sub(r"^(\d+/)+", "", first)
    if len(tokens) >= 3:
        top, frame = first, tokens[1]
    elif len(tokens) == 1:
        url = first
    return url, top, frame, subframe


def _parse_response_info(buf):
    """Decode the start of a pickled HttpResponseInfo (stream 0)."""
    info = {"request_time": None, "response_time": None, "status": None, "headers": {}}
    if len(buf) < 24:
        return info
    p = 4  # pickle payload size
    flags = struct.unpack_from("<i", buf, p)[0]
    p += 4
    if flags & (1 << 31) or flags < 0:  # RESPONSE_INFO_HAS_EXTRA_FLAGS
        p += 4
    req, resp = struct.unpack_from("<qq", buf, p)
    p += 16
    info["request_time"] = webkit_to_dt(req)
    info["response_time"] = webkit_to_dt(resp)
    # Newer versions insert extra int64 times before the header string; skip until
    # a length-prefixed string starting with "HTTP/" appears.
    for _ in range(4):
        if p + 4 > len(buf):
            break
        n = struct.unpack_from("<I", buf, p)[0]
        if 0 < n <= len(buf) - p - 4 and buf[p + 4:p + 9] == b"HTTP/":
            raw = buf[p + 4:p + 4 + n].split(b"\x00")
            status_line = raw[0].decode("latin-1", "replace")
            m = re.match(r"HTTP/[\d.]+\s+(\d{3})", status_line)
            info["status"] = int(m.group(1)) if m else None
            for line in raw[1:]:
                if b":" in line:
                    k, v = line.split(b":", 1)
                    info["headers"][k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
            break
        p += 8
    return info


def _decode_body(body, encoding):
    enc = (encoding or "").lower()
    try:
        if "gzip" in enc:
            return zlib.decompress(body, 16 + zlib.MAX_WBITS)
        if "deflate" in enc:
            try:
                return zlib.decompress(body)
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS)
        if enc == "br":
            return brotli.decompress(body) if brotli else b""
        if enc in ("zstd", "compress"):
            return b""
    except Exception:
        return b""
    return body


# Public alias: the file-extractor (extract.py) decodes cached bodies with this.
decode_body = _decode_body


def parse_entry(path, keep_body=False):
    try:
        with open(path, "rb") as f:
            d = f.read()
    except OSError:
        return None
    if len(d) < 24 + 2 * EOF_SIZE:
        return None
    magic, _version, key_len = struct.unpack_from("<QII", d, 0)
    if magic != SIMPLE_MAGIC or 24 + key_len > len(d):
        return None
    key = d[24:24 + key_len].decode("utf-8", "replace")
    entry, subframe = new_entry(os.path.basename(path), key, len(d))
    st = os.stat(path)
    entry["file_created"] = unix_to_dt(getattr(st, "st_birthtime", st.st_mtime))
    entry["file_modified"] = unix_to_dt(st.st_mtime)

    body = b""
    info = {"request_time": None, "response_time": None, "status": None, "headers": {}}
    eof0 = len(d) - EOF_SIZE
    m0, flags0, _crc, s0_size = struct.unpack_from("<QIII", d, eof0)
    if m0 == EOF_MAGIC:
        s0_end = eof0 - (32 if flags0 & FLAG_HAS_KEY_SHA256 else 0)
        s0_start = s0_end - s0_size
        if 24 + key_len <= s0_start - EOF_SIZE:
            info = _parse_response_info(d[s0_start:s0_end])
            eof1 = s0_start - EOF_SIZE
            if struct.unpack_from("<Q", d, eof1)[0] == EOF_MAGIC:
                body = d[24 + key_len:eof1]
    return finish_entry(entry, info, body, subframe, keep_body=keep_body)


def new_entry(source_file, key, size):
    """Start an entry dict from a cache key (shared by the simple and blockfile parsers)."""
    url, top, frame, subframe = _parse_key(key)
    return {"file": source_file, "key": key, "url": url, "top_frame_site": top,
            "frame_site": frame, "size": size, "deleted": False}, subframe


def finish_entry(entry, info, body, subframe, keep_body=False):
    """Add HTTP details, page title and page/visit classification to an entry.

    When keep_body is set, the raw (still-compressed) response body and its
    content-encoding are kept on the entry so extract.py can write it out as a file.
    """
    entry.update(info)
    headers = info["headers"]
    ctype = headers.get("content-type", "")
    if keep_body:
        entry["body_raw"] = body
        entry["content_encoding"] = headers.get("content-encoding")
    entry["content_type"] = ctype.split(";")[0].strip().lower()
    entry["body_size"] = len(body)
    entry["title"] = None
    entry["is_page"] = entry["content_type"] in ("text/html", "application/xhtml+xml")
    if entry["is_page"] and body:
        plain = _decode_body(body, headers.get("content-encoding"))
        m = _TITLE_RE.search(plain[:200000])
        if m:
            charset = "utf-8"
            cm = re.search(r"charset=([\w-]+)", ctype, re.I)
            if cm:
                charset = cm.group(1)
            try:
                t = m.group(1).decode(charset, "replace")
            except LookupError:
                t = m.group(1).decode("utf-8", "replace")
            entry["title"] = html.unescape(" ".join(t.split()))[:300] or None
    # A page the user navigated to is cached with its own site as the top-frame site
    # (site = scheme + registrable domain, so www.example.com falls under example.com).
    # Iframe documents ("s_" keys) and empty 204 responses are not visits.
    top, frame, url = entry["top_frame_site"], entry["frame_site"], entry["url"]
    entry["is_subframe"] = subframe
    entry["is_main_frame"] = (entry["is_page"] and not subframe and info["status"] != 204
                              and not url.split("?")[0].endswith("/favicon.ico")
                              and (top is None or (top == frame and _same_site(url, top))))
    entry["time"] = info["response_time"] or info["request_time"] or entry.get("file_created")
    return entry


def cache_format(cache_dir):
    """'blockfile' (Chrome on Windows), 'simple' (macOS/Linux/Android) or None."""
    if not cache_dir or not os.path.isdir(cache_dir):
        return None
    names = set(os.listdir(cache_dir))
    if "index" in names and "data_1" in names:
        return "blockfile"
    if any(re.fullmatch(r"[0-9a-f]{16}_0", n) for n in names):
        return "simple"
    return None


def parse_cache_dir(cache_dir, keep_body=False):
    """Parse a Chromium disk cache folder in either on-disk format."""
    if cache_format(cache_dir) == "blockfile":
        from .chrome_blockfile import parse_blockfile_dir
        return parse_blockfile_dir(cache_dir, keep_body=keep_body)
    entries = []
    if not cache_dir or not os.path.isdir(cache_dir):
        return entries
    for name in sorted(os.listdir(cache_dir)):
        if not re.fullmatch(r"[0-9a-f]{16}_0", name):
            continue
        e = parse_entry(os.path.join(cache_dir, name), keep_body=keep_body)
        if e and e["url"].startswith(("http://", "https://")):
            entries.append(e)
    return entries
