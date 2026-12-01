"""Case-file matching.

The examiner can upload the written case/brief as a PDF. This module reads the PDF's text,
pulls out candidate things to look for (URLs, domains, email addresses, quoted phrases and
listed keywords), and matches those terms against everything Revenant recovered from the
browser (live and deleted history, cached pages, and search queries).

This is deliberately a transparent keyword/entity search, not an AI that "understands" the
case: the examiner reviews and edits the extracted terms before anything is matched, so the
record always reflects a human decision about what was searched. Image-only (scanned) PDFs
have no selectable text and need OCR first, which is out of scope.
"""

import re


class CaseFileError(Exception):
    pass


# ---------------------------------------------------------------------------
# PDF text
# ---------------------------------------------------------------------------

def extract_pdf_text(path):
    """Return the selectable text of a PDF. Raises CaseFileError with a plain message."""
    try:
        from pypdf import PdfReader
    except Exception:
        raise CaseFileError(
            "PDF reading is not available in this build. (The pypdf component was not bundled.)")
    try:
        reader = PdfReader(path)
        if reader.is_encrypted:
            try:
                reader.decrypt("")        # many case PDFs are "encrypted" with an empty password
            except Exception:
                raise CaseFileError("This PDF is password-protected. Remove the password and try again.")
        parts = []
        for page in reader.pages:
            try:
                parts.append(page.extract_text() or "")
            except Exception:
                parts.append("")
        text = "\n".join(parts).strip()
    except CaseFileError:
        raise
    except Exception as e:
        raise CaseFileError(f"Could not read this PDF: {e.__class__.__name__}: {e}")
    if not text:
        raise CaseFileError(
            "No readable text found. This looks like a scanned (image-only) PDF; it needs OCR "
            "before Revenant can read it. You can still type the terms in by hand.")
    return text


# ---------------------------------------------------------------------------
# Candidate terms
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s)>\]}\"'<]+", re.I)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.I)
_QUOTE_RE = re.compile(r"[\"“‘']([^\"”’'\n]{2,80})[\"”’']")
_LABEL_RE = re.compile(
    r"(?im)^\s*(?:key ?words?|search(?: terms?| for)?|look(?:ing)? for|terms? of reference|"
    r"keywords of interest|scope|targets?)\s*[:\-]\s*(.+)$")

# domains that are structural noise, not investigative targets
_STOP_DOMAINS = {"example.com", "example.org", "w3.org", "schema.org"}
_TLD_HINT = re.compile(r"\.[a-z]{2,}$", re.I)


def _clean(term):
    return term.strip().strip(".,;:()[]{}\"'").strip()


def extract_terms(text, limit=200):
    """Return a de-duplicated list of {term, kind} candidates found in the case text."""
    out, seen = [], set()

    def add(term, kind):
        term = _clean(term)
        if not term or len(term) < 2:
            return
        key = term.lower()
        if key in seen or key in _STOP_DOMAINS:
            return
        seen.add(key)
        out.append({"term": term, "kind": kind})

    urls = _URL_RE.findall(text)
    for u in urls:
        add(u, "url")
    url_blob = " ".join(urls).lower()

    emails = _EMAIL_RE.findall(text)
    for e in emails:
        add(e, "email")
    email_blob = " ".join(emails).lower()

    for m in _LABEL_RE.findall(text):
        for piece in re.split(r"[,;]", m):
            add(piece, "keyword")

    for q in _QUOTE_RE.findall(text):
        add(q, "phrase")

    for d in _DOMAIN_RE.findall(text):
        dl = d.lower()
        if dl in url_blob or dl in email_blob:   # already part of a full URL or email
            continue
        if "@" in dl or not _TLD_HINT.search(dl):
            continue
        add(d, "domain")

    return out[:limit]


# ---------------------------------------------------------------------------
# Matching against recovered data
# ---------------------------------------------------------------------------

def _haystack(row):
    return " ".join([
        row.get("url", ""), row.get("title", ""), row.get("sources", ""),
    ]).lower()


def match_terms(terms, rows, searches=None, per_term_cap=500):
    """Match each term against recovered rows and search queries.

    `terms`    : list of {term, kind} (already confirmed/edited by the examiner)
    `rows`     : recovered URL rows (dicts with url/title/status/confidence/last_seen/sources)
    `searches` : list of recovered search queries (dicts with a 'term' field)
    Returns a list of {term, kind, count, met, searched_queries, hits[...]}.
    """
    searches = searches or []
    stacks = [(r, _haystack(r)) for r in rows]
    results = []
    for t in terms:
        term = (t.get("term") or "").strip()
        if not term:
            continue
        needle = term.lower()
        hits, seen = [], set()
        for r, hay in stacks:
            if needle in hay:
                u = r.get("url", "")
                if u in seen:
                    continue
                seen.add(u)
                hits.append({
                    "status": r.get("status", ""),
                    "confidence": r.get("confidence", ""),
                    "url": u,
                    "title": r.get("title", ""),
                    "last_seen": r.get("last_seen", ""),
                    "sources": r.get("sources", ""),
                })
        matched_queries = sorted({s["term"] for s in searches
                                  if s.get("term") and needle in s["term"].lower()})
        count = len(hits)
        results.append({
            "term": term,
            "kind": t.get("kind", "keyword"),
            "count": count,
            "met": bool(count or matched_queries),
            "searched_queries": matched_queries,
            "hits": hits[:per_term_cap],
            "capped": count > per_term_cap,
        })
    return results
