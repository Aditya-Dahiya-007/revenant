"""Score a Revenant case against the ground truth written by simulate_suspect.py.

    python3 tools/evaluate.py --case cases/demo1 --truth demo_suspect/ground_truth.json
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from revenant.correlate import normalize  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", required=True)
    ap.add_argument("--truth", required=True)
    a = ap.parse_args()
    with open(a.truth) as f:
        truth = json.load(f)
    with open(os.path.join(a.case, "report", "findings.json")) as f:
        found = json.load(f)

    deleted_truth = {normalize(u) for u in truth["deleted"]}
    visited_truth = {normalize(v["url"]) for v in truth["visited"]}
    rec = {normalize(u["url"]): u for u in found["urls"] if u["status"] == "Deleted"}
    live = {normalize(u["url"]) for u in found["urls"] if u["status"] == "Live"}

    hits = deleted_truth & set(rec)
    missed = deleted_truth - set(rec)
    extra = set(rec) - visited_truth
    wrong_live = deleted_truth & live
    titled = sum(1 for k in hits if rec[k]["title"])
    dated = sum(1 for k in hits if rec[k]["last_seen"])

    print(f"Scenario: {truth['scenario']}  (mode: {truth['mode']})")
    print(f"Deleted by suspect      : {len(deleted_truth)}")
    print(f"Recovered by Revenant   : {len(hits)}  ({100 * len(hits) / max(1, len(deleted_truth)):.0f}% recall)")
    print(f"  with page title       : {titled}")
    print(f"  with timestamp        : {dated}")
    print(f"Missed                  : {len(missed)}")
    print(f"Wrongly shown as live   : {len(wrong_live)}")
    print(f"Unexpected 'deleted' URLs (not visited in scenario): {len(extra)}")
    for k in sorted(hits):
        u = rec[k]
        print(f"  [{u['confidence']:6s}] {u['url']}  <- {', '.join(u['sources'])}")
    for k in sorted(missed):
        print(f"  MISSED  {k}")
    for k in sorted(extra):
        print(f"  EXTRA   {k}")


if __name__ == "__main__":
    main()
