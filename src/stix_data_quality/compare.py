"""Compare two STIX 2.1 datasets: which objects of A are in B, and how.

Usage: ``stix-dq compare A B [-o DIR]`` where A and B are bundles/envelopes
(.json or .json.gz) or directories with them.

Matching, on the latest version of each object, in three layers; an object of A
leaves at the first layer that finds a match:

  1. same STIX id, identical content
  2. same STIX id, different content (which side is newer, which properties differ)
  3. different id, same content key (fallback):
       * SCOs: the normalised observable value (domain, IP, URL, e-mail),
         a cryptographic file hash, or the ID-contributing properties of the
         STIX 2.1 deterministic ID for other SCO types
       * indicators: the normalised pattern (same rules as the overlap check)
       * other objects with a name: type + name (case-insensitive)
     Relationships and sightings are matched by id only. An object of A whose
     content key matches more than one object of B is counted as matched with
     status "ambiguous".

Everything is kept in a disk-backed SQLite database, so memory use does not
grow with the size of the datasets.
"""

import argparse
import csv
import hashlib
import json
import sqlite3
import sys
import tempfile
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .inputs import (InputFormatError, UsageError, check_inputs, find_inputs, iter_batches, scrub,
                     set_show_paths, show_paths, shown)
from .objects import norm_ts
from .overlap import (CRYPTO_HASHES, SCO_ID_PROPERTIES, expected_sco_id, file_hashes,
                      indicator_value_key, normalise_value)
from .patterns import analyze_pattern

SIDES = ("a", "b")
NO_CONTENT_KEY_TYPES = {"relationship", "sighting"}
VALUE_SCO_TYPES = {"domain-name", "ipv4-addr", "ipv6-addr", "url", "email-addr", "mac-addr"}
KEY_KINDS = ("sco_value", "pattern", "type_name")  # priority order
KEY_KIND_LABELS = {
    "sco_value": "SCO value",
    "pattern": "Indicator pattern (normalised)",
    "type_name": "type + name",
}
STATUS_ORDER = ("identical", "different", "matched_on_content", "ambiguous", "only_in_a",
                "only_in_b")
DETAIL_COLUMNS = ["status", "layer", "key_kind", "type", "id_a", "id_b", "modified_a",
                  "modified_b", "newer", "differing_properties", "candidates_in_b",
                  "match_value", "other_candidate_ids_b"]
MAX_OTHER_IDS = 20  # other candidates of an ambiguous match listed in the details file


# --------------------------------------------------------------------------
# Per-object normalisation
# --------------------------------------------------------------------------

def canonical(obj):
    """Content fingerprint text: property order and the order of labels are ignored."""
    if isinstance(obj.get("labels"), list):
        obj = {**obj, "labels": sorted(map(str, obj["labels"]))}
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def content_keys(obj):
    """[(kind, key, display)] content keys for the layer-3 fallback match."""
    kind = obj.get("type")
    if not isinstance(kind, str) or kind in NO_CONTENT_KEY_TYPES:
        return []
    if kind == "indicator":
        pattern = obj.get("pattern")
        if not isinstance(pattern, str):
            return []
        info = analyze_pattern(pattern)[1] if obj.get("pattern_type") == "stix" else None
        key, text = indicator_value_key(obj, info)
        return [("pattern", f"indicator|{key}", text)] if key else []
    if kind in SCO_ID_PROPERTIES:
        if kind in VALUE_SCO_TYPES and isinstance(obj.get("value"), str):
            _, value = normalise_value(kind, ["value"], obj["value"])
            return [("sco_value", f"{kind}|value|{value}", value)]
        if kind == "file":
            keys = [("sco_value", f"file|hashes.{alg}|{val}", f"{alg} {val}")
                    for alg, val in (file_hashes(obj) or []) if alg in CRYPTO_HASHES]
            if keys:
                return keys
        _, text = expected_sco_id(obj)
        return [("sco_value", f"{kind}|det|{text}", text[:300])] if text else []
    name = obj.get("name")
    if isinstance(name, str) and name.strip():
        norm = " ".join(name.split()).lower()
        return [("type_name", f"{kind}|name|{norm}", name.strip()[:300])]
    return []


def expired(obj, now):
    vu = norm_ts(obj.get("valid_until")) if obj.get("type") == "indicator" else ""
    return bool(vu) and vu < now


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE obj (side TEXT, id TEXT, type TEXT, modified TEXT, fp TEXT, body BLOB,
                  revoked INTEGER, expired INTEGER, PRIMARY KEY (side, id));
CREATE TABLE ckey (side TEXT, id TEXT, kind TEXT, key TEXT, display TEXT);
CREATE TABLE status (id_a TEXT, id_b TEXT, status TEXT, layer INTEGER, key_kind TEXT,
                     type TEXT, newer TEXT, diff TEXT, candidates INTEGER, value TEXT,
                     others TEXT);
"""


def checked_inputs(side, path):
    """Inputs of one side that pass the format pre-check (InputFormatError otherwise)."""
    inputs = find_inputs([path])
    if not inputs:
        raise InputFormatError(f"{side.upper()}: no .json/.json.gz files found in {shown(path)}")
    try:
        inputs = check_inputs(inputs, [path], allow_empty=True,
                              warn=lambda msg: print(f"{side.upper()}: {msg}", file=sys.stderr,
                                                     flush=True))
    except InputFormatError as exc:
        raise InputFormatError(f"dataset {side.upper()}: {exc}") from None
    return inputs


def load_side(db, side, inputs, batch_size, log):
    """Stream one dataset into SQLite, keeping the latest version of each object."""
    files = [f for f, _ in inputs]
    labels = [label for _, label in inputs]
    file_issues, stats = [], {"objects": 0, "skipped": 0}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    sql = """INSERT INTO obj VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(side, id) DO UPDATE SET
             type=excluded.type, modified=excluded.modified, fp=excluded.fp, body=excluded.body,
             revoked=excluded.revoked, expired=excluded.expired
             WHERE excluded.modified > obj.modified"""
    for _, batch in iter_batches(files, labels, batch_size, file_issues):
        rows = []
        for _, obj in batch:
            stats["objects"] += 1
            if not isinstance(obj, dict) or not isinstance(obj.get("id"), str) \
                    or not isinstance(obj.get("type"), str):
                stats["skipped"] += 1
                continue
            text = canonical(obj)
            rows.append((side, obj["id"], obj["type"], norm_ts(obj.get("modified")),
                         hashlib.sha256(text.encode("utf-8")).hexdigest(),
                         zlib.compress(text.encode("utf-8")),
                         int(obj.get("revoked") is True), int(expired(obj, now))))
        db.executemany(sql, rows)
    db.commit()
    unique = db.execute("SELECT COUNT(*) FROM obj WHERE side = ?", (side,)).fetchone()[0]
    log(f"{side.upper()}: {stats['objects']:,} objects read, {unique:,} unique")
    return {"files": labels, "objects_read": stats["objects"], "unique_objects": unique,
            "skipped_objects": stats["skipped"],
            "input_errors": [x[7] for x in file_issues if x[1] == "INPUT_ERROR"]}


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------

def differing_properties(body_a, body_b):
    a, b = json.loads(zlib.decompress(body_a)), json.loads(zlib.decompress(body_b))
    return sorted(k for k in set(a) | set(b) if k != "modified" and a.get(k) != b.get(k))


def add_content_keys(db, side, col):
    rows = []
    cur = db.execute(f"""SELECT o.id, o.body FROM obj o WHERE o.side = ? AND o.type NOT IN
                         ('relationship', 'sighting')
                         AND NOT EXISTS (SELECT 1 FROM status s WHERE s.{col} = o.id)""", (side,))
    for oid, body in cur.fetchall():
        for kind, key, display in content_keys(json.loads(zlib.decompress(body))):
            rows.append((side, oid, kind, key, display))
        if len(rows) >= 5000:
            db.executemany("INSERT INTO ckey VALUES (?,?,?,?,?)", rows)
            rows = []
    db.executemany("INSERT INTO ckey VALUES (?,?,?,?,?)", rows)


def match(db, log):
    ins = "INSERT INTO status VALUES (?,?,?,?,?,?,?,?,?,?,?)"
    # layers 1 and 2: same id
    rows = []
    cur = db.execute("""SELECT a.id, a.type, a.fp = b.fp, a.modified, b.modified, a.body, b.body
                        FROM obj a JOIN obj b ON b.side = 'b' AND b.id = a.id
                        WHERE a.side = 'a'""")
    for oid, otype, same, ma, mb, body_a, body_b in cur:
        if same:
            rows.append((oid, oid, "identical", 1, None, otype, None, None, None, None, None))
        else:
            newer = "a" if ma > mb else "b" if mb > ma else "same"
            diff = ",".join(differing_properties(body_a, body_b))
            rows.append((oid, oid, "different", 2, None, otype, newer, diff, None, None, None))
    db.executemany(ins, rows)
    db.execute("CREATE INDEX st_a ON status(id_a)")
    db.execute("CREATE INDEX st_b ON status(id_b)")
    log(f"Layer 1/2 (same id): {len(rows):,} objects")
    # content keys only for objects without an id match (pattern parsing is the slow part)
    for side, col in (("a", "id_a"), ("b", "id_b")):
        add_content_keys(db, side, col)
    db.execute("CREATE INDEX ck ON ckey(side, key)")

    # layer 3: content keys of objects that did not match on id
    db.execute("""CREATE TEMP TABLE cand AS
        SELECT ka.id AS id_a, kb.id AS id_b, ka.kind AS kind, ka.display AS display
        FROM ckey ka JOIN ckey kb ON kb.side = 'b' AND kb.key = ka.key
        WHERE ka.side = 'a'
          AND NOT EXISTS (SELECT 1 FROM status s WHERE s.id_a = ka.id)
          AND NOT EXISTS (SELECT 1 FROM status s WHERE s.id_b = kb.id)""")
    db.execute("CREATE INDEX cand_b ON cand(id_b)")
    by_a = {}
    for id_a, id_b, kind, display in db.execute("SELECT * FROM cand ORDER BY id_a, id_b"):
        e = by_a.setdefault(id_a, {"b": [], "kind": kind, "display": display})
        if id_b not in e["b"]:
            e["b"].append(id_b)
        if KEY_KINDS.index(kind) < KEY_KINDS.index(e["kind"]):
            e["kind"], e["display"] = kind, display
    b_users = {}
    for id_a, e in by_a.items():
        for id_b in e["b"]:
            b_users[id_b] = b_users.get(id_b, 0) + 1
    rows = []
    types = dict(db.execute("SELECT id, type FROM obj WHERE side = 'a'")) if by_a else {}
    for id_a, e in by_a.items():
        ambiguous = len(e["b"]) > 1 or b_users[e["b"][0]] > 1
        rows.append((id_a, e["b"][0], "ambiguous" if ambiguous else "matched_on_content", 3,
                     e["kind"], types.get(id_a), None, None, len(e["b"]), e["display"],
                     " ".join(e["b"][1:MAX_OTHER_IDS + 1]) or None))
    db.executemany(ins, rows)
    log(f"Layer 3 (content key): {len(rows):,} objects")
    # objects of A that are not matched: also show ambiguous B candidates as matched
    db.execute("""INSERT INTO status
        SELECT a.id, NULL, 'only_in_a', NULL, NULL, a.type, NULL, NULL, NULL, NULL, NULL FROM obj a
        WHERE a.side = 'a' AND NOT EXISTS (SELECT 1 FROM status s WHERE s.id_a = a.id)""")
    db.execute("""INSERT INTO status
        SELECT NULL, b.id, 'only_in_b', NULL, NULL, b.type, NULL, NULL, NULL, NULL, NULL FROM obj b
        WHERE b.side = 'b' AND NOT EXISTS (SELECT 1 FROM status s WHERE s.id_b = b.id)
          AND NOT EXISTS (SELECT 1 FROM cand c WHERE c.id_b = b.id)""")
    db.commit()


# --------------------------------------------------------------------------
# Figures
# --------------------------------------------------------------------------

def pct(n, total):
    return round(100 * n / total, 1) if total else None


SUMMARY_HINT = ("it must be the summary.json of an earlier audit run of that dataset, "
                "e.g. stix-dq -i A.json -o report-a/ creates report-a/summary.json; "
                "stix-dq compare does not create it")


def read_summary(option, path):
    """Parsed summary.json of an audit run, or UsageError with a clear reason."""
    p = Path(path)
    if not p.is_file():
        raise UsageError(f"invalid option: {option}: file not found: {shown(path)} ({SUMMARY_HINT}; "
                         "a relative path is taken from the directory you run stix-dq in)")
    try:
        s = json.loads(p.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise UsageError(f"invalid option: {option}: {shown(path)} is not valid JSON "
                         f"({SUMMARY_HINT})") from None
    if isinstance(s, dict) and s.get("report") == "compare":
        raise UsageError(f"invalid option: {option}: {shown(path)} is the output of stix-dq "
                         f"compare, not of an audit run ({SUMMARY_HINT})")
    if not (isinstance(s, dict) and str(s.get("tool", "")).startswith("stix-data-quality")
            and isinstance(s.get("quality_scores_pct"), dict) and isinstance(s.get("totals"), dict)):
        raise UsageError(f"invalid option: {option}: {shown(path)} is not a stix-dq "
                         f"summary.json ({SUMMARY_HINT})")
    return s


def load_quality(path, option="--summary"):
    """The figures the comparison uses from a stix-dq summary.json (or None)."""
    if not path:
        return None
    s = read_summary(option, path)
    t, i = s.get("totals", {}), s.get("indicators", {})
    return {
        "file": shown(path),
        "tool": s.get("tool"),
        "settings": s.get("settings", {}),
        "quality_scores_pct": s.get("quality_scores_pct", {}),
        "overall_quality_pct": s.get("overall_quality_pct"),
        "key_figures": {
            "unique_objects": t.get("unique_objects"),
            "errors": t.get("errors"),
            "warnings": t.get("warnings"),
            "urgent_findings": t.get("urgent_findings"),
            "missing_references": s.get("references", {}).get("missing"),
            "indicators_without_threat_context": (
                (i.get("contextless") or 0) + (i.get("thin_context") or 0)
                if i else None),
        },
    }


def build_summary(db, args, side_info, elapsed):
    one = lambda q, p=(): db.execute(q, p).fetchone()[0]  # noqa: E731
    counts = dict(db.execute("SELECT status, COUNT(*) FROM status GROUP BY status"))
    c = {k: counts.get(k, 0) for k in STATUS_ORDER}
    total_a, total_b = side_info["a"]["unique_objects"], side_info["b"]["unique_objects"]
    in_both = c["identical"] + c["different"] + c["matched_on_content"] + c["ambiguous"]
    by_type = {}
    for otype, status, n in db.execute(
            "SELECT type, status, COUNT(*) FROM status GROUP BY type, status"):
        by_type.setdefault(otype, {k: 0 for k in STATUS_ORDER})[status] = n
    per_type = []
    for otype, v in by_type.items():
        a_n = v["identical"] + v["different"] + v["matched_on_content"] + v["ambiguous"] \
            + v["only_in_a"]
        per_type.append({"type": otype, **v, "total": sum(v.values()), "in_a": a_n,
                         "coverage_pct": pct(a_n - v["only_in_a"], a_n)})
    per_type.sort(key=lambda x: (-x["total"], x["type"]))
    newer = dict(db.execute(
        "SELECT newer, COUNT(*) FROM status WHERE status = 'different' GROUP BY newer"))
    props = {}
    for (diff,) in db.execute("SELECT diff FROM status WHERE status = 'different'"):
        for p in filter(None, (diff or "").split(",")):
            props[p] = props.get(p, 0) + 1
    layer3 = dict(db.execute("""SELECT key_kind, COUNT(*) FROM status
                                WHERE status = 'matched_on_content' GROUP BY key_kind"""))
    only_a_expired = one("""SELECT COUNT(*) FROM status s JOIN obj o ON o.side = 'a'
                            AND o.id = s.id_a WHERE s.status = 'only_in_a' AND o.expired""")
    only_a_revoked = one("""SELECT COUNT(*) FROM status s JOIN obj o ON o.side = 'a'
                            AND o.id = s.id_a WHERE s.status = 'only_in_a' AND o.revoked""")
    q = {"a": load_quality(args.summary_a, "--summary-a"),
         "b": load_quality(args.summary_b, "--summary-b")}
    settings_diff = []
    if q["a"] and q["b"]:
        sa, sb = q["a"]["settings"], q["b"]["settings"]
        for k in sorted(set(sa) | set(sb)):
            va, vb = sa.get(k), sb.get(k)
            if k == "warninglists":
                va, vb = len(va or []), len(vb or [])
            if k != "workers" and va != vb:
                settings_diff.append({"setting": k, "a": va, "b": vb})
        if q["a"]["tool"] != q["b"]["tool"]:
            settings_diff.insert(0, {"setting": "tool", "a": q["a"]["tool"], "b": q["b"]["tool"]})
    return {
        "tool": f"stix-data-quality {__version__}",
        "report": "compare",
        "generated": datetime.now().astimezone().isoformat(timespec="seconds"),
        "names": {"a": args.name_a, "b": args.name_b},
        "inputs": {k: side_info[k] for k in SIDES},
        "runtime_seconds": round(elapsed, 1),
        "totals": {
            "objects_a": total_a, "objects_b": total_b, "in_both": in_both,
            **c,
            "coverage_of_a_in_b_pct": pct(in_both, total_a),
            "identical_pct_of_a": pct(c["identical"], total_a),
            "only_in_a_expired_indicators": only_a_expired,
            "only_in_a_revoked": only_a_revoked,
        },
        "same_id_different_content": {
            "total": c["different"], "b_newer": newer.get("b", 0), "a_newer": newer.get("a", 0),
            "same_modified": newer.get("same", 0),
            "properties": [{"property": k, "objects": v}
                           for k, v in sorted(props.items(), key=lambda x: (-x[1], x[0]))],
        },
        "content_key_matches": {k: layer3.get(k, 0) for k in KEY_KINDS},
        "per_type": per_type,
        "quality": q,
        "quality_settings_differ": settings_diff,
        "details_file": None,
        "examples": examples(db),
    }


def examples(db):
    """One example per finding (the report shows these; the details file has all)."""
    out = {}
    queries = {
        "only_in_a": "status = 'only_in_a'",
        "same_modified": "status = 'different' AND newer = 'same'",
        "a_newer": "status = 'different' AND newer = 'a'",
        "b_newer": "status = 'different' AND newer = 'b'",
        "content_sco_value": "status = 'matched_on_content' AND key_kind = 'sco_value'",
        "content_pattern": "status = 'matched_on_content' AND key_kind = 'pattern'",
        "content_type_name": "status = 'matched_on_content' AND key_kind = 'type_name'",
        "ambiguous": "status = 'ambiguous'",
        "only_in_b": "status = 'only_in_b'",
    }
    for name, where in queries.items():
        row = db.execute(f"""SELECT id_a, id_b, type, diff, candidates, value FROM status
                             WHERE {where} ORDER BY COALESCE(id_a, id_b) LIMIT 1""").fetchone()
        if row:
            id_a, id_b, otype, diff, cands, value = row
            mod = {}
            for side, oid in (("a", id_a), ("b", id_b)):
                if oid:
                    mod[side] = db.execute("SELECT modified FROM obj WHERE side=? AND id=?",
                                           (side, oid)).fetchone()[0]
            out[name] = {"id_a": id_a, "id_b": id_b, "type": otype, "differs": diff,
                         "candidates_in_b": cands, "match_value": value,
                         "modified_a": mod.get("a") or None, "modified_b": mod.get("b") or None}
    return out


def export_details(db, path, delimiter=";"):
    fmt = "jsonl" if str(path).endswith(".jsonl") else "csv"
    order = " ".join(f"WHEN '{s}' THEN {i}" for i, s in enumerate(STATUS_ORDER))
    cur = db.execute(f"""SELECT s.status, s.layer, s.key_kind, s.type, s.id_a, s.id_b,
            oa.modified, ob.modified, s.newer, s.diff, s.candidates, s.value, s.others
        FROM status s LEFT JOIN obj oa ON oa.side = 'a' AND oa.id = s.id_a
                      LEFT JOIN obj ob ON ob.side = 'b' AND ob.id = s.id_b
        ORDER BY CASE s.status {order} END, s.type, COALESCE(s.id_a, s.id_b)""")
    written = 0
    with open(path, "w", encoding="utf-8-sig" if fmt == "csv" else "utf-8", newline="") as f:
        writer = csv.writer(f, delimiter=delimiter) if fmt == "csv" else None
        if writer:
            writer.writerow(DETAIL_COLUMNS)
        for row in cur:
            row = ["" if v is None else v for v in row]
            if writer:
                writer.writerow(row)
            else:
                f.write(json.dumps(dict(zip(DETAIL_COLUMNS, row)), ensure_ascii=False) + "\n")
            written += 1
    return written


# --------------------------------------------------------------------------
# Command
# --------------------------------------------------------------------------

def run(args):
    from .compare_report import write_compare_html

    t0 = time.time()
    if args.workdir and not Path(args.workdir).is_dir():
        raise UsageError(f"invalid option: --workdir: directory not found: {shown(args.workdir)}")
    # check the summaries before the (possibly long) comparison starts
    for option, path in (("--summary-a", args.summary_a), ("--summary-b", args.summary_b)):
        if path:
            read_summary(option, path)
    if bool(args.summary_a) != bool(args.summary_b):
        print("Warning: only one of --summary-a/--summary-b given: the quality comparison "
              "needs both and is left out", file=sys.stderr)

    def log(msg):
        if not args.quiet:
            print(f"[{time.time() - t0:7.1f}s] {msg}", file=sys.stderr, flush=True)

    # check both inputs before reading either, so a bad B does not waste a long load of A
    checked = {side: checked_inputs(side, path)
               for side, path in zip(SIDES, (args.dataset_a, args.dataset_b))}
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="stix-compare-", dir=args.workdir) as tmp:
        db = sqlite3.connect(Path(tmp) / "compare.sqlite")
        db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;" + SCHEMA)
        side_info = {}
        for side, inputs in checked.items():
            side_info[side] = load_side(db, side, inputs, args.batch_size, log)
        damaged = [f"{side.upper()}: {m}" for side in SIDES for m in side_info[side]["input_errors"]]
        if damaged and not args.allow_partial:
            raise InputFormatError(
                "damaged input, the comparison would be incomplete, so no report was written:\n  "
                + "\n  ".join(damaged)
                + "\nFix the file(s), or use --allow-partial to write the report anyway.")
        match(db, log)
        summary = build_summary(db, args, side_info, time.time() - t0)
        details = out_dir / args.details
        summary["details_file"] = details.name
        summary["details_written"] = export_details(db, details, args.csv_delimiter)
        db.close()
    (out_dir / "compare-summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    write_compare_html(summary, out_dir / "compare.html")

    t = summary["totals"]
    print(f"\nSTIX dataset comparison: A {t['objects_a']:,} objects, B {t['objects_b']:,} objects")
    print(f"A in B: {t['in_both']:,} ({t['coverage_of_a_in_b_pct']}%) | identical "
          f"{t['identical']:,} | same id, different content {t['different']:,} | other id "
          f"{t['matched_on_content'] + t['ambiguous']:,} ({t['ambiguous']:,} ambiguous)")
    print(f"Only in A: {t['only_in_a']:,} | Only in B: {t['only_in_b']:,}")
    where = out_dir if show_paths() else Path(out_dir.name)
    print(f"\nReport:   {where / 'compare.html'}")
    print(f"Figures:  {where / 'compare-summary.json'}")
    print(f"Details:  {where / details.name} ({summary['details_written']:,} rows)")
    if damaged:
        print("\nWARNING: the comparison is INCOMPLETE, these inputs are damaged:", file=sys.stderr)
        for msg in damaged:
            print(f"  {msg}", file=sys.stderr)
        return 2
    return 1 if args.fail_if_missing and t["only_in_a"] else 0


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="stix-dq compare",
        description="Compare two STIX 2.1 datasets: which objects of A are in B, and how")
    p.add_argument("dataset_a", help="Dataset A: bundle/envelope (.json/.json.gz) or directory")
    p.add_argument("dataset_b", help="Dataset B: bundle/envelope (.json/.json.gz) or directory")
    p.add_argument("--out-dir", "-o", default="stix-compare-report",
                   help="Directory for compare.html, compare-summary.json and the details file")
    p.add_argument("--name-a", default="A", help="Display name of dataset A (e.g. the source)")
    p.add_argument("--name-b", default="B", help="Display name of dataset B")
    p.add_argument("--summary-a", metavar="FILE", default=None,
                   help="Input, optional: summary.json of an earlier audit run on A "
                        "(stix-dq -i A -o report-a/ creates report-a/summary.json); with "
                        "--summary-b it adds the quality comparison. compare does not create it")
    p.add_argument("--summary-b", metavar="FILE", default=None,
                   help="Input, optional: summary.json of an earlier audit run on B")
    p.add_argument("--details", default="compare-details.csv",
                   help="Details file name: one row per object; .csv (semicolon) or .jsonl")
    p.add_argument("--csv-delimiter", default=";", help="CSV delimiter (default ';')")
    p.add_argument("--batch-size", type=int, default=2000, help="Objects per database batch")
    p.add_argument("--workdir", default=None, help="Directory for the temporary SQLite database")
    p.add_argument("--allow-partial", action="store_true",
                   help="Write the report even when an input is damaged part-way (marked "
                        "incomplete, exit code 2)")
    p.add_argument("--fail-if-missing", action="store_true",
                   help="Exit code 1 when objects of A are missing in B")
    p.add_argument("--quiet", "-q", action="store_true", help="No progress messages")
    p.add_argument("--show-paths", action="store_true",
                   help="Show full file paths (default: file names only)")
    p.add_argument("--debug", action="store_true", help="Show a full Python traceback on errors")
    args = p.parse_args(argv)
    if args.batch_size < 1:
        p.error("--batch-size must be >= 1")
    if len(args.csv_delimiter) != 1:
        p.error("--csv-delimiter must be a single character")
    set_show_paths(args.show_paths)
    try:
        return run(args)
    except KeyboardInterrupt:
        sys.exit("Interrupted")
    except UsageError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - clean message instead of a traceback
        if args.debug:
            raise
        if isinstance(exc, OSError) and exc.filename:
            msg = f"{exc.strerror or type(exc).__name__}: {shown(exc.filename)}"
        else:
            msg = scrub(exc)
        sys.exit(f"Error: {msg} (run with --debug for details)")
