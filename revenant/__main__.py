"""Command-line interface.

    python3 -m revenant profiles
    python3 -m revenant collect [--case DIR] [--case-id ID] [--examiner NAME]
    python3 -m revenant scan    --profile PATH --case DIR --case-id ID --examiner NAME
    python3 -m revenant acquire --profile PATH --case DIR --case-id ID --examiner NAME
    python3 -m revenant analyze --case DIR
    python3 -m revenant carve   FILE.sqlite
"""

import argparse
import json
import os
import sys

from . import TOOL_NAME, __version__
from .acquire import AcquisitionError, acquire
from .collect import collect, print_profiles
from .launcher import run_launcher
from .webui import run_ui
from .discover import discover, problem_hint
from .correlate import analyze
from .report import write_report
from .sqlite_carver import carve_database
from .timeutil import fmt

BANNER = rf"""
  ____                                  _
 |  _ \ _____   _____ _ __   __ _ _ __ | |_
 | |_) / _ \ \ / / _ \ '_ \ / _` | '_ \| __|
 |  _ <  __/\ V /  __/ | | | (_| | | | | |_
 |_| \_\___| \_/ \___|_| |_|\__,_|_| |_|\__|   v{__version__}
 Deleted browser history recovery for Chrome, Brave, Edge (macOS / Windows / Linux)
"""


def cmd_profiles(args):
    found = discover(args.user_data_dir or ())
    if not found:
        print("No Chromium browser profiles found on this computer.")
        return
    print_profiles(found)
    if any(p["status"] != "ok" for p in found):
        print("\n" + problem_hint())
    print("\nTip: 'collect' acquires and analyses all of these profiles in one go.")


def cmd_ui(args):
    run_ui(out_dir=args.out, host=args.host, port=args.port,
           open_browser=not args.no_browser, usb=args.usb)


def cmd_launch(args):
    run_launcher(out_dir=args.out, host=args.host, port=args.port,
                 open_browser=not args.no_browser, usb=args.usb)


def cmd_collect(args):
    collect(case_dir=args.case, out_dir=args.out, case_id=args.case_id, examiner=args.examiner,
            notes=args.notes, extra_dirs=args.user_data_dir or (), browsers=args.browser,
            current_user_only=args.current_user_only, acquire_only=args.acquire_only, usb=args.usb)


def _acquire(args):
    try:
        return acquire(args.profile, args.case, args.case_id, args.examiner, args.notes or "",
                       cache_dir=args.cache)
    except AcquisitionError as e:
        sys.exit(str(e))


def cmd_acquire(args):
    _acquire(args)
    print(f"\nEvidence and chain-of-custody log saved in {os.path.abspath(args.case)}")


def cmd_analyze(args):
    case_dir = os.path.abspath(args.case)
    case_file = os.path.join(case_dir, "case.json")
    if not os.path.isfile(case_file):
        sys.exit(f"No case.json in {case_dir}. Run 'acquire' first.")
    with open(case_file, encoding="utf-8") as f:
        case = json.load(f)
    findings = analyze(os.path.join(case_dir, "evidence"))
    path = write_report(case, findings, os.path.join(case_dir, "report"))
    deleted = [u for u in findings["urls"] if u["status"] == "Deleted"]
    live = [u for u in findings["urls"] if u["status"] == "Live"]
    print("\n" + "=" * 70)
    print(f" Live history URLs      : {len(live)}")
    print(f" Deleted URLs recovered : {len(deleted)}")
    for r in findings["carving"]:
        print(f"   {r.database:26s} {len(r.records):4d} carved records | {r.verdict()}")
    print("=" * 70)
    for u in deleted[:15]:
        title = f"  ({u['title'][:40]})" if u["title"] else ""
        print(f" [{u['confidence']:6s}] {u['url'][:80]}{title}")
    if len(deleted) > 15:
        print(f" ... and {len(deleted) - 15} more")
    print(f"\nReport: {path}")


def cmd_scan(args):
    cmd_acquire(args)
    cmd_analyze(args)


def cmd_carve(args):
    res = carve_database(args.database, os.path.basename(args.database))
    print(f"{res.database}: page size {res.page_size}, {res.page_count} pages, "
          f"{res.freelist_count} freelist pages, {res.free_bytes:,} free bytes scanned")
    print(res.verdict())
    for e in res.errors:
        print("error:", e)
    for r in res.records:
        vals = {k: (v if not isinstance(v, bytes) else f"<{len(v)} bytes>") for k, v in r.values.items()}
        print(f"[{r.table}] rowid={r.rowid} @{r.offset} ({r.source}) {vals}")
    print(f"{len(res.records)} deleted records recovered")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="revenant", description=f"{TOOL_NAME}: recover deleted browser history")
    ap.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("profiles", help="list every Chromium browser profile on this computer")
    p.add_argument("--user-data-dir", action="append", help="also look in this browser data folder")
    p.set_defaults(fn=cmd_profiles)

    p = sub.add_parser("collect", help="find, acquire and analyse every browser profile on this computer")
    p.add_argument("--case", help="case folder to create (default: OUT/<computer>_<date>_<time>)")
    p.add_argument("--out", default="cases", help="parent folder for automatically named cases")
    p.add_argument("--case-id", help="asked for if omitted")
    p.add_argument("--examiner", help="asked for if omitted")
    p.add_argument("--notes", default="")
    p.add_argument("--browser", action="append", help="only this browser (chrome, brave, edge, chromium)")
    p.add_argument("--user-data-dir", action="append",
                   help="also collect profiles from this browser data folder (or a single profile folder)")
    p.add_argument("--current-user-only", action="store_true", help="skip other user accounts")
    p.add_argument("--acquire-only", action="store_true", help="copy and hash only, analyse later")
    p.add_argument("--usb", action="store_true", help=argparse.SUPPRESS)
    p.set_defaults(fn=cmd_collect)

    p = sub.add_parser("ui", help="open the graphical interface in a web browser")
    p.add_argument("--out", default="cases", help="where recovered cases are written")
    p.add_argument("--host", default="127.0.0.1", help=argparse.SUPPRESS)
    p.add_argument("--port", type=int, default=0, help="fixed port (default: pick a free one)")
    p.add_argument("--no-browser", action="store_true", help="do not open a browser automatically")
    p.add_argument("--usb", action="store_true", help=argparse.SUPPRESS)
    p.set_defaults(fn=cmd_ui)

    p = sub.add_parser("launch", help="landing page to choose Revenant or CDR_Tech")
    p.add_argument("--out", default="cases", help="where recovered cases are written")
    p.add_argument("--host", default="127.0.0.1", help=argparse.SUPPRESS)
    p.add_argument("--port", type=int, default=0, help="fixed port (default: pick a free one)")
    p.add_argument("--no-browser", action="store_true", help="do not open a browser automatically")
    p.add_argument("--usb", action="store_true", help=argparse.SUPPRESS)
    p.set_defaults(fn=cmd_launch)

    def case_args(p):
        p.add_argument("--profile", required=True, help="browser profile folder (e.g. .../Chrome/Default)")
        p.add_argument("--case", required=True, help="new folder for this case")
        p.add_argument("--case-id", required=True)
        p.add_argument("--examiner", required=True)
        p.add_argument("--notes", default="")
        p.add_argument("--cache", help="disk cache folder (auto-detected if omitted)")

    p = sub.add_parser("acquire", help="copy and hash evidence from a profile")
    case_args(p)
    p.set_defaults(fn=cmd_acquire)
    p = sub.add_parser("scan", help="acquire + analyze in one step")
    case_args(p)
    p.set_defaults(fn=cmd_scan)
    p = sub.add_parser("analyze", help="analyze an acquired case and write the report")
    p.add_argument("--case", required=True)
    p.set_defaults(fn=cmd_analyze)
    p = sub.add_parser("carve", help="carve deleted records from any SQLite file")
    p.add_argument("database")
    p.set_defaults(fn=cmd_carve)

    args = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # never crash on unusual characters in titles
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    print(BANNER)
    args.fn(args)


if __name__ == "__main__":
    main()
