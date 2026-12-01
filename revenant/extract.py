"""Extract individual cached files (pages, images, documents) from an acquired cache.

The acquisition copies the browser's raw cache entries onto the USB, but those are stored in
Chromium's own container format - an examiner cannot just open them. This module reads each
entry, decompresses its response body, and writes it out as a normal file (page.html,
image.jpg, report.pdf ...) into <case>/recovered_files/ so it can be reviewed - after it has
been passed through the CDR_Tech sanitiser (see cdr_bridge.py).
"""

import os
import re
from urllib.parse import unquote, urlsplit

from .chrome_cache import cache_format, decode_body, parse_cache_dir

# Map a response content-type to a file extension. Covers the common web content types; an
# unknown type falls back to .bin so the file is still written and can be inspected.
_EXT_BY_TYPE = {
    "text/html": ".html", "application/xhtml+xml": ".html",
    "text/css": ".css", "text/plain": ".txt",
    "application/javascript": ".js", "text/javascript": ".js", "application/json": ".json",
    "application/xml": ".xml", "text/xml": ".xml",
    "image/jpeg": ".jpg", "image/png": ".png", "image/gif": ".gif", "image/webp": ".webp",
    "image/svg+xml": ".svg", "image/x-icon": ".ico", "image/vnd.microsoft.icon": ".ico",
    "image/bmp": ".bmp", "image/tiff": ".tiff",
    "application/pdf": ".pdf", "application/zip": ".zip",
    "application/msword": ".doc",
    "application/vnd.ms-excel": ".xls",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "font/woff2": ".woff2", "font/woff": ".woff",
    "application/octet-stream": ".bin",
}


def _ext_for(content_type, url):
    ct = (content_type or "").split(";")[0].strip().lower()
    if ct in _EXT_BY_TYPE:
        return _EXT_BY_TYPE[ct]
    # fall back to the extension on the URL path, if any
    path = urlsplit(url).path
    base = os.path.basename(unquote(path))
    _, dot, ext = base.rpartition(".")
    if dot and 1 <= len(ext) <= 5 and ext.isalnum():
        return "." + ext.lower()
    return ".bin"


def _name_for(url, content_type, used):
    """A readable, unique, filesystem-safe name for a recovered file."""
    parts = urlsplit(url)
    host = (parts.hostname or "site").replace(":", "_")
    base = os.path.basename(unquote(parts.path)) or "index"
    base = base.rsplit(".", 1)[0]                       # drop any URL extension; we set our own
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{host}_{base}").strip("_") or "file"
    stem = stem[:80]
    ext = _ext_for(content_type, url)
    name = stem + ext
    n = 2
    while name.lower() in used:
        name = f"{stem}_{n}{ext}"
        n += 1
    used.add(name.lower())
    return name


def extract_cached_files(evidence_dir, out_dir, min_bytes=1, progress=None, log=None):
    """Write every recoverable cached response body to out_dir as an openable file.

    Returns a list of dicts: {name, url, title, content_type, size, status}.
    status is "Deleted" for an entry carved from freed cache space, else "Cached".
    """
    log = log or (lambda *a: None)
    cache_dir = os.path.join(evidence_dir, "cache")
    fmt = cache_format(cache_dir)
    if not fmt:
        log("No disk cache was recovered, so there are no cached files to extract.")
        return []
    entries = parse_cache_dir(cache_dir, keep_body=True)
    total = len(entries)
    log(f"Scanning {total} cache entries for openable files ...")
    os.makedirs(out_dir, exist_ok=True)
    used = set()
    files = []
    for i, e in enumerate(entries, 1):
        if progress:
            progress(i, total)
        raw = e.get("body_raw")
        if not raw:
            continue
        data = decode_body(raw, e.get("content_encoding"))
        if not data or len(data) < min_bytes:
            continue
        ctype = e.get("content_type") or ""
        name = _name_for(e["url"], ctype, used)
        try:
            with open(os.path.join(out_dir, name), "wb") as f:
                f.write(data)
        except OSError as ex:
            log(f"  could not write {name}: {ex}")
            continue
        files.append({
            "name": name,
            "url": e["url"],
            "title": e.get("title") or "",
            "content_type": ctype,
            "size": len(data),
            "status": "Deleted" if e.get("deleted") else "Cached",
        })
    if progress:
        progress(total, total)
    files.sort(key=lambda f: (f["content_type"], -f["size"]))
    log(f"Extracted {len(files)} files to {out_dir}")
    return files
