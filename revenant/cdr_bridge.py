"""Bridge to the CDR_Tech sanitiser.

A file recovered from a suspect's browser cache is untrusted - it may carry an embedded
macro, PDF JavaScript, a polyglot image or other active content. Before Revenant lets the
examiner open such a file, it is passed through CDR_Tech (Content Disarm & Reconstruction),
which rebuilds a clean copy and reports what it stripped or blocked.

CDR_Tech's per-type engines are stand-alone scripts invoked as:
    python core/<engine>.py <input> <output>     (run with cwd = the cdr_tech folder)
and exit 0 = clean copy written, 2 = blocked by policy (nothing written), 1 = bad usage.
Each run also drops reports/<inputstem>_cdr_report.json listing the threats found.
"""

import json
import os
import subprocess
import sys

# File extension -> CDR_Tech engine (mirrors cdr_tech/app.py ENGINE_MAP).
ENGINE_MAP = {
    ".pdf": "core/pdf_cdr.py",
    ".xlsx": "core/xlsx_cdr.py", ".xlsm": "core/xlsx_cdr.py",
    ".docx": "core/docx_cdr.py",
    ".txt": "core/text_cdr.py",
    ".jpg": "core/image_cdr.py", ".jpeg": "core/image_cdr.py",
    ".png": "core/image_cdr.py", ".gif": "core/image_cdr.py",
    ".zip": "core/zip_cdr.py",
    # Text-based web files: the text engine redacts active content (scripts, shell
    # commands, long base64) so a cached page can be previewed with its code neutralised.
    ".html": "core/text_cdr.py", ".htm": "core/text_cdr.py", ".css": "core/text_cdr.py",
    ".js": "core/text_cdr.py", ".json": "core/text_cdr.py", ".xml": "core/text_cdr.py",
    ".svg": "core/text_cdr.py",
}


def cdr_dir():
    """Locate the cdr_tech folder: an env override, else alongside the revenant package."""
    env = os.environ.get("REVENANT_CDR_DIR")
    if env and os.path.isdir(env):
        return os.path.abspath(env)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cand = os.path.join(root, "cdr_tech")
    return cand if os.path.isdir(cand) else None


def available():
    """True if CDR_Tech is present and can be invoked."""
    d = cdr_dir()
    return bool(d and os.path.isfile(os.path.join(d, "app.py")))


def supported(ext):
    return (ext or "").lower() in ENGINE_MAP


def _read_threats(cdr_root, input_path):
    stem = os.path.splitext(os.path.basename(input_path))[0]
    rep = os.path.join(cdr_root, "reports", f"{stem}_cdr_report.json")
    if not os.path.isfile(rep):
        return [], None
    try:
        with open(rep, encoding="utf-8") as f:
            data = json.load(f)
        return data.get("threats", []) or [], rep
    except (OSError, ValueError):
        return [], rep


def sanitize(input_path, output_path, ext=None, timeout=180):
    """Run one recovered file through CDR_Tech.

    Returns a dict with:
      ok          - the engine ran and produced a verdict
      blocked     - True if CDR refused to reconstruct (dangerous content)
      unsupported - True if CDR has no engine for this file type
      status      - "clean" | "cleaned" | "blocked"
      threats     - list of {category, name} found
      output_path - path to the sanitised copy (when not blocked)
      error       - message when ok is False, or the reason a file was blocked
    """
    d = cdr_dir()
    if not d:
        return {"ok": False, "error": "CDR_Tech is not installed next to Revenant."}
    ext = (ext or os.path.splitext(input_path)[1]).lower()
    engine = ENGINE_MAP.get(ext)
    if not engine:
        return {"ok": False, "unsupported": True,
                "error": f"CDR_Tech has no sanitiser for {ext or 'this file type'}."}
    input_path = os.path.abspath(input_path)
    output_path = os.path.abspath(output_path)
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    try:
        proc = subprocess.run([sys.executable, engine, input_path, output_path],
                              cwd=d, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "The sanitiser timed out on this file."}
    except OSError as e:
        return {"ok": False, "error": f"Could not start the sanitiser: {e}"}

    threats, report_path = _read_threats(d, input_path)
    if proc.returncode == 0 and os.path.isfile(output_path):
        return {"ok": True, "blocked": False,
                "status": "cleaned" if threats else "clean",
                "threats": threats, "output_path": output_path, "report_path": report_path}
    if proc.returncode == 2:
        return {"ok": True, "blocked": True, "status": "blocked", "threats": threats,
                "report_path": report_path,
                "error": "CDR_Tech blocked this file: its content could not be safely rebuilt."}
    msg = (proc.stderr or proc.stdout or "the sanitiser failed").strip()
    return {"ok": False, "error": msg[:400], "threats": threats}
