"""Parser for Chromium session files (SNSS format) in the profile's Sessions folder.

Session_<time> files record every tab's navigation stack so the browser can restore it;
Tabs_<time> files record recently closed tabs. Deleting single history entries does not
rewrite these files, so they keep URLs, page titles and navigation times of pages that
are no longer in History.

File layout: "SNSS" + int32 version, then commands: uint16 size, uint8 id, payload.
Navigation commands (id 6 in Session files, id 1 in Tabs files) hold a pickled
SerializedNavigationEntry: tab id, index, URL, title (UTF-16), page state, transition,
type mask, referrer, referrer policy, original URL, UA override flag, timestamp ...

Newer Chrome versions can also write encrypted session files (Sessions_Encrypted, SNSS
version 5 with a "v1x" prefix). Those need the user's Keychain key, so they are reported
but not decoded.
"""

import os
import struct

from .live_dbs import transition_name
from .timeutil import webkit_to_dt

NAV_COMMANDS = {"Session": 6, "Tabs": 1}


class _Pickle:
    def __init__(self, buf):
        self.b = buf
        self.p = 4  # skip pickle payload-size header

    def i32(self):
        v = struct.unpack_from("<i", self.b, self.p)[0]
        self.p += 4
        return v

    def i64(self):
        v = struct.unpack_from("<q", self.b, self.p)[0]
        self.p += 8
        return v

    def string(self):
        n = self.i32()
        if n < 0 or self.p + n > len(self.b):
            raise ValueError("bad string")
        s = self.b[self.p:self.p + n]
        self.p += (n + 3) & ~3
        return s.decode("utf-8", "replace")

    def string16(self):
        n = self.i32()
        if n < 0 or self.p + 2 * n > len(self.b):
            raise ValueError("bad string16")
        s = self.b[self.p:self.p + 2 * n]
        self.p += (2 * n + 3) & ~3
        return s.decode("utf-16-le", "replace")


def _parse_navigation(payload):
    r = _Pickle(payload)
    nav = {"tab_id": r.i32(), "index": r.i32(), "url": r.string()}
    if not nav["url"] or ":" not in nav["url"][:20]:
        return None
    nav["title"] = None
    nav["time"] = None
    nav["transition"] = None
    try:
        nav["title"] = r.string16() or None
        r.string()                      # encoded page state
        nav["transition"] = r.i32()
        r.i32()                         # type mask
        nav["referrer"] = r.string()
        r.i32()                         # referrer policy (obsolete)
        nav["original_url"] = r.string()
        r.i32()                         # is overriding user agent
        nav["time"] = webkit_to_dt(r.i64())
    except (ValueError, struct.error):
        pass  # older/shorter formats: keep what we have
    nav["transition_name"] = transition_name(nav["transition"]) if nav["transition"] is not None else ""
    return nav


def parse_snss(path):
    """Return (navigations, status) for one session file."""
    try:
        with open(path, "rb") as f:
            d = f.read()
    except OSError as e:
        return [], f"unreadable: {e}"
    if d[:4] != b"SNSS" or len(d) < 8:
        return [], "not an SNSS file"
    version = struct.unpack_from("<i", d, 4)[0]
    base = os.path.basename(path)
    if version >= 5 or d[12:15] in (b"v10", b"v11"):
        return [], f"encrypted (SNSS v{version}); needs the Keychain key"
    kind = "Tabs" if base.startswith("Tabs") else "Session"
    wanted = NAV_COMMANDS[kind]
    navs, off = [], 8
    while off + 3 <= len(d):
        size = struct.unpack_from("<H", d, off)[0]
        if size == 0 or off + 2 + size > len(d):
            break
        cid = d[off + 2]
        if cid == wanted:
            try:
                nav = _parse_navigation(d[off + 3: off + 2 + size])
            except (ValueError, struct.error):
                nav = None
            if nav:
                nav["file"] = base
                nav["kind"] = "closed tab" if kind == "Tabs" else "session tab"
                navs.append(nav)
        off += 2 + size
    return navs, f"SNSS v{version}, {len(navs)} navigation records"


def parse_sessions(profile_dir):
    navs, files = [], []
    for sub in ("Sessions", "Sessions_Encrypted"):
        folder = os.path.join(profile_dir, sub)
        if not os.path.isdir(folder):
            continue
        for name in sorted(os.listdir(folder)):
            p = os.path.join(folder, name)
            if not os.path.isfile(p):
                continue
            got, status = parse_snss(p)
            files.append({"file": f"{sub}/{name}", "status": status, "navigations": len(got)})
            navs += got
    return navs, files
