"""Forensically sound acquisition of a Chromium profile.

Rules this module follows:
  * Source files are only ever opened for reading as raw bytes. They are never opened
    with SQLite, because simply opening a database can replay or truncate its journal
    and destroy deleted records.
  * Every file is hashed (SHA-256) before copying, the copy is hashed, and the source is
    hashed again afterwards. Matching hashes prove the copy is exact and the source was
    not modified by the acquisition.
  * Copies are made read-only and every step is written to an acquisition log that
    doubles as the chain-of-custody record.
"""

import getpass
import hashlib
import json
import os
import platform
import shutil
import stat
import time as _time

from . import TOOL_NAME, __version__
from .discover import browser_running as _running
from .discover import cache_dir_for
from .timeutil import iso, now_utc

# Files inside a profile directory that hold browsing evidence.
PROFILE_FILES = [
    "History", "History-journal", "History-wal",
    "Favicons", "Favicons-journal", "Favicons-wal",
    "Top Sites", "Top Sites-journal", "Top Sites-wal",
    "Shortcuts", "Shortcuts-journal", "Shortcuts-wal",
    "Network Action Predictor", "Network Action Predictor-journal",
    "Preferences",
]
# Directories copied in full.
PROFILE_DIRS = ["Sessions", "Sessions_Encrypted"]
CACHE_SUBDIR = os.path.join("Cache", "Cache_Data")
PERMISSION_HELP = (
    "macOS denied access to {path}.\n"
    "Give your terminal app Full Disk Access: System Settings > Privacy & Security > "
    "Full Disk Access > enable Terminal (or iTerm), then reopen the terminal and retry."
)


def sha256_file(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            block = f.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def copy_and_hash(src, dst, chunk=1024 * 1024):
    """Copy src to dst while hashing the source in the same read pass.

    Returns the source's SHA-256. This reads the source once for the copy+hash instead of
    once to copy and again to hash, which roughly halves the I/O on large cache folders.
    """
    h = hashlib.sha256()
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        while True:
            block = fi.read(chunk)
            if not block:
                break
            h.update(block)
            fo.write(block)
    shutil.copystat(src, dst)  # preserve timestamps, like shutil.copy2
    return h.hexdigest()


def detect_browser(profile):
    p = profile.lower()
    if "brave" in p:
        return "Brave"
    if "edge" in p:
        return "Microsoft Edge"
    if "chromium" in p:
        return "Chromium"
    if "chrome" in p:
        return "Google Chrome"
    return "Chromium-based"


def find_cache_dir(profile):
    return cache_dir_for(profile)


def browser_running(profile):
    return _running(os.path.dirname(os.path.abspath(profile)))


class AcquisitionError(Exception):
    pass


def _list_sources(profile, cache_dir):
    items = []  # (source_path, relative_destination)
    for name in PROFILE_FILES:
        src = os.path.join(profile, name)
        if os.path.isfile(src):
            items.append((src, os.path.join("profile", name)))
    for d in PROFILE_DIRS:
        base = os.path.join(profile, d)
        if not os.path.isdir(base):
            continue
        for root, _dirs, files in os.walk(base):
            for f in sorted(files):
                src = os.path.join(root, f)
                rel = os.path.relpath(src, profile)
                items.append((src, os.path.join("profile", rel)))
    if cache_dir and os.path.isdir(cache_dir):
        try:
            names = sorted(os.listdir(cache_dir))
        except PermissionError:
            names = []
        for f in names:
            src = os.path.join(cache_dir, f)
            if os.path.isfile(src):
                items.append((src, os.path.join("cache", f)))
    return items


def acquire(profile, case_dir, case_id, examiner, notes="", cache_dir=None, log=print, extra=None,
            include_cache=True, progress=None):
    profile = os.path.abspath(os.path.expanduser(profile))
    if not os.path.isdir(profile):
        raise AcquisitionError(f"Profile folder not found: {profile}")
    if cache_dir is None:
        cache_dir = find_cache_dir(profile)
    if not include_cache:
        cache_dir = None   # caller asked to skip the (large, slow) disk cache
    case_dir = os.path.abspath(case_dir)
    evidence_dir = os.path.join(case_dir, "evidence")
    if os.path.exists(evidence_dir) and os.listdir(evidence_dir):
        raise AcquisitionError(f"Case folder already holds evidence: {evidence_dir}. Use a new case folder.")
    os.makedirs(evidence_dir, exist_ok=True)

    started = now_utc()
    running = browser_running(profile)
    if running:
        log("WARNING: the browser appears to be running (SingletonLock present). "
            "Quit it for a stable acquisition; files may change during copying.")

    try:
        sources = _list_sources(profile, cache_dir)
        if not os.path.isfile(os.path.join(profile, "History")):
            raise AcquisitionError(f"No History file in {profile}; is this a browser profile?")
        open(os.path.join(profile, "History"), "rb").close()
    except PermissionError:
        raise AcquisitionError(PERMISSION_HELP.format(path=profile))
    log(f"Acquiring {len(sources)} files from {profile}")
    if cache_dir:
        log(f"Disk cache: {cache_dir}")
    else:
        log("Disk cache: not found")

    manifest = []
    failed = 0
    total = len(sources)
    bytes_done = 0
    start = _time.monotonic()
    last_report = start
    if progress:
        progress(0, total, 0)
    for i, (src, rel) in enumerate(sources, 1):
        # Progress: a line every 500 files or every 3 seconds, so a big cache never looks frozen.
        now = _time.monotonic()
        if i == 1 or i % 500 == 0 or now - last_report >= 3:
            pct = f"{100 * i // total}%" if total else ""
            log(f"  copying {i}/{total} ({pct}, {bytes_done // (1024 * 1024)} MB hashed) ...")
            last_report = now
        if progress:
            progress(i, total, bytes_done)
        dst = os.path.join(evidence_dir, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        try:
            st = os.stat(src)
            h_before = copy_and_hash(src, dst)  # one read pass: copy + source hash
            h_copy = sha256_file(dst)
            h_after = sha256_file(src)
            os.chmod(dst, stat.S_IREAD)  # read-only (works on Windows too)
            bytes_done += st.st_size
        except OSError as e:
            # e.g. a file locked by a running browser on Windows, or no permission
            failed += 1
            log(f"  could not copy {rel}: {e.__class__.__name__}: {e}")
            manifest.append({"source": src, "copy": None, "size": None, "error": str(e),
                             "copy_verified": False, "source_unchanged": False})
            continue
        manifest.append({
            "source": src,
            "copy": rel.replace(os.sep, "/"),
            "size": st.st_size,
            "source_mtime": iso(_ts(st.st_mtime)),
            "source_birthtime": iso(_ts(getattr(st, "st_birthtime", None))),
            "sha256_source_before": h_before,
            "sha256_copy": h_copy,
            "sha256_source_after": h_after,
            "copy_verified": h_before == h_copy,
            "source_unchanged": h_before == h_after,
        })

    if progress:
        progress(total, total, bytes_done)
    finished = now_utc()
    verified = sum(m["copy_verified"] for m in manifest)
    unchanged = sum(m["source_unchanged"] for m in manifest)
    case = {
        "tool": f"{TOOL_NAME} {__version__}",
        "case_id": case_id,
        "examiner": examiner,
        "notes": notes,
        "browser": detect_browser(profile),
        "profile_path": profile,
        "cache_path": cache_dir,
        "acquisition_host": platform.node(),
        "acquisition_os": f"{platform.system()} {platform.release()}",
        "acquired_by_os_user": getpass.getuser(),
        "browser_running_at_acquisition": running,
        "started_utc": iso(started),
        "finished_utc": iso(finished),
        "file_count": len(manifest) - failed,
        "files_failed": failed,
        "files_verified": verified,
        "sources_unchanged": unchanged,
        "manifest": manifest,
    }
    if extra:
        case.update(extra)
    with open(os.path.join(case_dir, "case.json"), "w", encoding="utf-8") as f:
        json.dump(case, f, indent=2)
    _write_custody(case_dir, case)
    secs = _time.monotonic() - start
    log(f"Copied {len(manifest) - failed} files ({bytes_done // (1024 * 1024)} MB) in {secs:.0f}s: "
        f"{verified} verified by hash, {unchanged} sources unchanged"
        + (f", {failed} could not be copied." if failed else "."))
    return case


def _ts(value):
    from .timeutil import unix_to_dt
    return unix_to_dt(value) if value else None


def _write_custody(case_dir, case):
    lines = [
        f"CHAIN OF CUSTODY / ACQUISITION LOG  ({case['tool']})",
        "=" * 64,
        f"Case ID        : {case['case_id']}",
        f"Examiner       : {case['examiner']}",
        f"Browser        : {case['browser']}",
        f"Profile        : {case['profile_path']}",
        f"Disk cache     : {case['cache_path']}",
        f"Host / OS      : {case['acquisition_host']} / {case['acquisition_os']}",
        f"Started (UTC)  : {case['started_utc']}",
        f"Finished (UTC) : {case['finished_utc']}",
        f"Browser running: {case['browser_running_at_acquisition']}",
        f"Files copied   : {case['file_count']} "
        f"(verified {case['files_verified']}, sources unchanged {case['sources_unchanged']})",
        f"Notes          : {case['notes']}",
        f"User account   : {case.get('user_account', '')}",
        "",
        "Method: raw read-only byte copy. Sources were never opened with SQLite.",
        "",
        "SHA-256 manifest:",
    ]
    for m in case["manifest"]:
        if m.get("error"):
            lines.append(f"  [FAILED] {m['source']}  ({m['error']})")
            continue
        flag = "OK" if m["copy_verified"] and m["source_unchanged"] else "CHECK"
        lines.append(f"  [{flag}] {m['sha256_copy']}  {m['copy']}  ({m['size']} bytes)")
    lines += ["", "Transfer of custody:", "  Released by: ____________  Date/Time: ____________",
              "  Received by: ____________  Date/Time: ____________"]
    with open(os.path.join(case_dir, "chain_of_custody.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
