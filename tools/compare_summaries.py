#!/usr/bin/env python3
"""Compare two summary.json files from stix-data-quality (or stix_quality_audit.py).

Usage: python3 tools/compare_summaries.py report_old/summary.json report_new/summary.json

Prints only version, settings, totals and counts per finding code; no object IDs,
names, paths or values, so the output is safe to share.
"""
import json
import sys


def load(path):
    with open(path, encoding="utf-8") as f:
        s = json.load(f)
    codes = {c["code"]: (c["severity"], c["count"]) for c in s.get("issues_by_code", [])}
    return s, codes


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    (a, ca), (b, cb) = load(sys.argv[1]), load(sys.argv[2])
    print(f"{'':34} {'OLD':>14} {'NEW':>14}")
    ver = lambda x: str(x.get("tool", "?")).split()[-1]  # noqa: E731
    print(f"{'version':34} {ver(a):>14} {ver(b):>14}")
    sa, sb = a.get("settings", {}), b.get("settings", {})
    for k in sorted(set(sa) | set(sb)):
        if k == "warninglists":
            va, vb = len(sa.get(k) or []), len(sb.get(k) or [])
        else:
            va, vb = sa.get(k, "-"), sb.get(k, "-")
        flag = "  <-- different" if va != vb else ""
        print(f"setting {k:26} {str(va):>14} {str(vb):>14}{flag}")
    print(f"{'input files':34} {len(a.get('inputs', [])):>14} {len(b.get('inputs', [])):>14}")
    ta, tb = a.get("totals", {}), b.get("totals", {})
    for k in ("objects_incl_versions", "unique_objects", "revoked", "patterns_checked",
              "errors", "warnings", "info"):
        flag = "  <-- different" if ta.get(k) != tb.get(k) else ""
        print(f"total {k:28} {str(ta.get(k, '-')):>14} {str(tb.get(k, '-')):>14}{flag}")
    print("\nFinding codes with a different severity or count (severity: e/w/i):")
    rows = []
    for code in sorted(set(ca) | set(cb)):
        x, y = ca.get(code), cb.get(code)
        if x != y:
            fx = f"{x[0][0]} {x[1]:,}" if x else "-"
            fy = f"{y[0][0]} {y[1]:,}" if y else "-"
            delta = (y[1] if y else 0) - (x[1] if x else 0)
            rows.append((abs(delta), code, fx, fy, delta))
    for _, code, fx, fy, delta in sorted(rows, reverse=True):
        print(f"  {code:32} {fx:>14} {fy:>14} {delta:>+12,}")
    if not rows:
        print("  none")


if __name__ == "__main__":
    main()
