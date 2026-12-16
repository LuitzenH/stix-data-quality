"""Statistics, quality dimensions and the machine-readable summary."""

import collections
from datetime import datetime, timezone

from . import __version__
from .codes import (
    CODE_ADVICE,
    CODE_INFO,
    LOW_CODES,
    RECOMMENDATION_CODES,
    URGENT_CODES,
    WARNING_CODES,
    code_priority,
)
from .consistency import pycountry
from .constants import MARKING_SLICES, combo_label, pct


# --------------------------------------------------------------------------
# Statistics
# --------------------------------------------------------------------------


def language_summary(st, args):
    """Texts in another language than the preferred one (low priority)."""
    import re
    state = getattr(args, "language_state", "off")
    out = {"state": state, "preferred": getattr(args, "language", "en"),
           "texts_checked": st.stats.get("language_texts_seen", 0),
           "objects": 0, "texts": 0, "tag_mismatch": 0,
           "by_language": [], "by_field": [], "by_type": [], "examples": []}
    if state != "on":
        return out
    rows = st.q("SELECT object_id, object_type, path, message FROM issues "
                "WHERE code = 'LANGUAGE_NOT_PREFERRED'")
    langs, fields, types, objects = {}, {}, {}, set()
    for oid, otype, path, msg in rows:
        m = re.search(r"\[([a-z]{2,3})\]", msg or "")
        lang = m.group(1) if m else "und"
        langs[lang] = langs.get(lang, 0) + 1
        field = re.sub(r"\[\d+\]", "[]", path or "")
        fields[field] = fields.get(field, 0) + 1
        if oid not in objects:
            types[otype] = types.get(otype, 0) + 1
        objects.add(oid)
    from .language import language_name
    out.update({
        "objects": len(objects), "texts": len(rows),
        "examples": [{"id": oid, "type": otype, "field": path, "message": msg}
                     for oid, otype, path, msg in sorted(rows, key=lambda r: (str(r[1]), str(r[0])))[:10]],
        "tag_mismatch": st.one("SELECT COUNT(*) FROM issues WHERE code = 'LANGUAGE_TAG_MISMATCH'"),
        "by_language": [{"language": k, "name": "unidentified (non-Latin script)" if k == "und"
                         else language_name(k), "texts": v}
                        for k, v in sorted(langs.items(), key=lambda x: (-x[1], x[0]))],
        "by_field": [{"field": k, "texts": v}
                     for k, v in sorted(fields.items(), key=lambda x: (-x[1], x[0]))],
        "by_type": [{"type": k, "objects": v}
                    for k, v in sorted(types.items(), key=lambda x: (-x[1], str(x[0])))],
    })
    return out


def build_summary(st, args, files, elapsed):
    one, q = st.one, st.q
    scope = ("('sdo','sro')" if args.marking_scope == "sdo-sro" else "('sdo','sro','sco')")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    versions_total = st.stats["objects"]
    unique = one("SELECT COUNT(*) FROM latest")
    errors = one("SELECT COUNT(*) FROM issues WHERE severity='error'")
    warnings = one("SELECT COUNT(*) FROM issues WHERE severity='warning'")
    infos = one("SELECT COUNT(*) FROM issues WHERE severity='info'")
    struct_codes = tuple(c for c, (cat, _) in CODE_INFO.items() if cat == "structure")
    struct_bad = one(
        f"SELECT COUNT(*) FROM (SELECT DISTINCT file, pos FROM issues "
        f"WHERE severity='error' AND pos > 0 AND code IN ({','.join('?' * len(struct_codes))}))",
        struct_codes)

    mark_app = one(f"SELECT COUNT(*) FROM latest WHERE cat IN {scope}")
    mark_ok = one(f"SELECT COUNT(*) FROM latest WHERE cat IN {scope} AND n_markings > 0")
    mark_unres = one("SELECT COUNT(DISTINCT object_id) FROM issues WHERE code='MARKING_UNRESOLVED'")

    auth_app = one("""SELECT COUNT(*) FROM latest l WHERE cat IN ('sdo','sro')
        AND NOT (type='identity' AND created_by IS NULL
                 AND EXISTS (SELECT 1 FROM authors_used a WHERE a.id=l.id))""")
    auth_missing = one("SELECT COUNT(*) FROM issues WHERE code='AUTHOR_MISSING'")
    auth_bad = one("SELECT COUNT(*) FROM issues WHERE code IN ('AUTHOR_UNRESOLVED','AUTHOR_NOT_IDENTITY')")
    auth_ok = max(auth_app - auth_missing - auth_bad, 0)

    refs_total = one("SELECT COUNT(*) FROM lrefs")
    refs_missing = one("""SELECT COUNT(*) FROM lrefs r
        WHERE NOT EXISTS (SELECT 1 FROM latest l WHERE l.id=r.target)
          AND NOT EXISTS (SELECT 1 FROM external e WHERE e.id=r.target)""")
    missing_targets = q("""SELECT r.target, COUNT(*) n FROM lrefs r
        WHERE NOT EXISTS (SELECT 1 FROM latest l WHERE l.id=r.target)
          AND NOT EXISTS (SELECT 1 FROM external e WHERE e.id=r.target)
        GROUP BY r.target ORDER BY n DESC LIMIT 15""")
    missing_by_type = q("""SELECT substr(target, 1, instr(target, '--') - 1) t,
               COUNT(DISTINCT target), COUNT(*) FROM lrefs r
        WHERE NOT EXISTS (SELECT 1 FROM latest l WHERE l.id=r.target)
          AND NOT EXISTS (SELECT 1 FROM external e WHERE e.id=r.target)
        GROUP BY t ORDER BY 3 DESC""")

    ind_total = one("SELECT COUNT(*) FROM ind_context")
    ind_levels = dict(q("SELECT level, COUNT(*) FROM ind_context GROUP BY level"))
    ind_contextless = ind_levels.get("none", 0)
    ind_thin = ind_levels.get("thin", 0)
    ind_threat = sum(ind_levels.get(k, 0) for k in ("direct", "via_observable", "sighting"))
    ind_contextless_in_container = one(
        "SELECT COUNT(*) FROM ind_context WHERE level IN ('none', 'thin') AND n_cont > 0")
    ind_expired = one("SELECT COUNT(*) FROM ind_context WHERE valid_until IS NOT NULL "
                      "AND valid_until < ?", (now,))
    ind_parts = q("""SELECT SUM(has_labels), SUM(has_desc), SUM(n_direct > 0),
                            SUM(n_via_obs > 0), SUM(n_obs > 0), SUM(n_sight > 0),
                            SUM(n_cont > 0) FROM ind_context""")[0]
    ind_pattern_types = q("""SELECT COALESCE(pattern_type,'(none)'), COUNT(*) FROM ind_context
                             GROUP BY 1 ORDER BY 2 DESC""")
    revoked = one("SELECT COUNT(*) FROM latest WHERE revoked=1")

    by_type = q("SELECT type, COUNT(*) FROM latest GROUP BY type ORDER BY 2 DESC")
    sdo_orphans = q("""SELECT l.type, COUNT(*), SUM(r.id IS NULL) FROM latest l
        LEFT JOIN relcount r ON r.id = l.id
        WHERE l.cat='sdo' AND l.revoked=0
          AND l.type NOT IN ('identity','report','grouping','note','opinion','marking-definition')
        GROUP BY l.type ORDER BY 3 DESC""")

    authors = q("""SELECT l.created_by, COALESCE(i.name, '(not in dataset)'), COUNT(*)
        FROM latest l LEFT JOIN latest i ON i.id = l.created_by
        WHERE l.created_by IS NOT NULL GROUP BY l.created_by ORDER BY 3 DESC LIMIT 15""")
    markings = q("""SELECT r.target, COALESCE(m.name, e.label, '(unknown)'), COUNT(DISTINCT r.src_id)
        FROM lrefs r LEFT JOIN latest m ON m.id = r.target LEFT JOIN external e ON e.id = r.target
        WHERE r.path = 'object_marking_refs' GROUP BY r.target ORDER BY 3 DESC LIMIT 15""")

    by_code = q("""SELECT code, severity, COUNT(*), COUNT(DISTINCT object_id)
                   FROM issues GROUP BY code, severity ORDER BY 3 DESC""")

    label_count = collections.Counter(n for _, n, _ in markings)
    # marking breakdown: every object in scope lands in exactly one slice
    slice_counts = dict(q(f"""SELECT CASE
            WHEN t.id IS NULL THEN CASE WHEN l.n_markings > 0 THEN 'other' ELSE 'none' END
            WHEN t.n_tlp > 1 THEN 'multi'
            WHEN t.n_tlp = 1 THEN 'tlp' || t.rank
            ELSE 'other' END AS k, COUNT(*)
        FROM latest l LEFT JOIN obj_tlp t ON t.id = l.id
        WHERE l.cat IN {scope} GROUP BY k"""))
    breakdown = [{"key": k, "label": label, "objects": slice_counts.get(k, 0),
                  "pct": pct(slice_counts.get(k, 0), mark_app)}
                 for k, label, _, _ in MARKING_SLICES]
    combos = collections.Counter()
    cur_id, cur_labels = None, set()
    for oid, label in st.db.execute(f"""
            SELECT r.src_id, COALESCE(m.name, e.label, '(unresolved marking)')
            FROM lrefs r JOIN latest l ON l.id = r.src_id
            LEFT JOIN latest m ON m.id = r.target LEFT JOIN external e ON e.id = r.target
            WHERE r.path = 'object_marking_refs' AND l.cat IN {scope}
            ORDER BY r.src_id"""):
        if oid != cur_id:
            if cur_id is not None:
                combos[combo_label(cur_labels)] += 1
            cur_id, cur_labels = oid, set()
        cur_labels.add(label)
    if cur_id is not None:
        combos[combo_label(cur_labels)] += 1
    no_omr = mark_app - sum(combos.values())
    if no_omr:
        combos["(no object_marking_refs)"] = no_omr

    def priority_table(codes):
        rows = []
        for code in sorted(codes, key=lambda c: list(CODE_INFO).index(c)):
            n, objs = q("SELECT COUNT(*), COUNT(DISTINCT object_id) FROM issues WHERE code=?",
                        (code,))[0]
            rows.append({"code": code, "category": CODE_INFO[code][0],
                         "description": CODE_INFO[code][1], "advice": CODE_ADVICE.get(code, ""),
                         "count": n, "objects": objs})
        return rows

    age_buckets = q("""SELECT CASE
            WHEN modified = '' THEN 'unknown'
            WHEN julianday(?) - julianday(substr(modified, 1, 19)) < 30 THEN '< 30 days'
            WHEN julianday(?) - julianday(substr(modified, 1, 19)) < 90 THEN '30-90 days'
            WHEN julianday(?) - julianday(substr(modified, 1, 19)) < 365 THEN '90-365 days'
            WHEN julianday(?) - julianday(substr(modified, 1, 19)) < 730 THEN '1-2 years'
            ELSE '> 2 years' END AS bucket, COUNT(*)
        FROM ind_context GROUP BY bucket""", (now[:19],) * 4)
    age_order = ["< 30 days", "30-90 days", "90-365 days", "1-2 years", "> 2 years", "unknown"]
    age = dict(age_buckets)
    conf = dict(q("""SELECT CASE WHEN confidence IS NULL THEN 'missing'
            WHEN confidence = 0 THEN '0'
            WHEN confidence < 30 THEN '1-29' WHEN confidence < 70 THEN '30-69'
            ELSE '70-100' END AS b, COUNT(*)
        FROM latest WHERE revoked = 0 AND type IN ('indicator', 'relationship') GROUP BY b"""))

    # ---- overlap and duplicates
    dup_codes = ("INDICATOR_DUPLICATE", "SCO_DUPLICATE", "HASH_PAIRING_CONFLICT")
    ov_objects = one("SELECT COUNT(*) FROM ov")
    ov_bad = one(f"""SELECT COUNT(*) FROM ov WHERE id IN (
        SELECT object_id FROM issues WHERE code IN ({','.join('?' * len(dup_codes))}))""",
                 dup_codes)

    def n_issues(code):
        return one("SELECT COUNT(*) FROM issues WHERE code = ?", (code,))

    top_sources = []
    for key, txt, otype, n_src, n_obj in q("""
            SELECT value_key, txt, type, n_src, n_obj FROM ov_src
            ORDER BY n_src DESC, n_obj DESC, txt LIMIT 15"""):
        names = [n for (n,) in q("""
            SELECT DISTINCT COALESCE(i.name, CASE WHEN o.author = '' THEN '(no author)'
                                                  ELSE o.author END)
            FROM ov o LEFT JOIN latest i ON i.id = o.author
            WHERE o.value_key = ? ORDER BY 1""", (key,))]
        top_sources.append({"value": txt, "type": otype, "sources": n_src, "objects": n_obj,
                            "authors": names})
    overlap = {
        "objects_with_value": ov_objects,
        "distinct_values": one("SELECT COUNT(DISTINCT value_key) FROM ov"),
        "duplicate_groups_indicators": one("SELECT COUNT(*) FROM ov_same "
                                           "WHERE value_key NOT LIKE 's:%'"),
        "duplicate_groups_scos": one("SELECT COUNT(*) FROM ov_same WHERE value_key LIKE 's:%'"),
        "indicator_duplicates": n_issues("INDICATOR_DUPLICATE"),
        "sco_duplicates": n_issues("SCO_DUPLICATE"),
        "sco_ids_not_deterministic": n_issues("SCO_ID_NOT_DETERMINISTIC"),
        "values_with_multiple_sources": one("SELECT COUNT(*) FROM ov_src"),
        "objects_with_multiple_sources": n_issues("VALUE_MULTIPLE_SOURCES"),
        "multihash_objects": one("SELECT COUNT(DISTINCT id) FROM lhash WHERE is_multi = 1"),
        "hashes_covered_by_multihash": n_issues("HASH_COVERED_BY_MULTIHASH"),
        "conflicting_hash_pairings": n_issues("HASH_PAIRING_CONFLICT"),
        "top_multi_source_values": top_sources,
    }

    # ---- consistency and completeness
    cons_warn = sorted(c for c, (cat, _) in CODE_INFO.items()
                       if cat == "consistency" and (c in WARNING_CODES or c in URGENT_CODES))
    latest_total = one("SELECT COUNT(*) FROM latest WHERE revoked = 0")
    cons_bad = one(f"""SELECT COUNT(DISTINCT object_id) FROM issues
                       WHERE object_id IS NOT NULL AND code IN ({','.join('?' * len(cons_warn))})""",
                   tuple(cons_warn))
    comp_rows = q("""SELECT type, missing_fields, COUNT(*) FROM latest
                     WHERE revoked = 0 AND missing_fields IS NOT NULL
                     GROUP BY type, missing_fields""")
    comp = {}
    for otype, missing, n in comp_rows:
        e = comp.setdefault(otype, {"type": otype, "objects": 0, "complete": 0, "missing": {}})
        e["objects"] += n
        if not missing:
            e["complete"] += n
        for field in filter(None, (missing or "").split(",")):
            e["missing"][field] = e["missing"].get(field, 0) + n
    comp_list = sorted(comp.values(), key=lambda e: -e["objects"])
    for e in comp_list:
        e["pct_complete"] = pct(e["complete"], e["objects"])
    comp_app = sum(e["objects"] for e in comp_list)
    comp_ok = sum(e["complete"] for e in comp_list)
    consistency = {
        "objects_checked": latest_total,
        "objects_with_consistency_issues": cons_bad,
        "iso_3166_available": pycountry is not None,
        "tld_list": getattr(args, "tld_source", None),
        "locations": one("SELECT COUNT(*) FROM latest WHERE type = 'location' AND revoked = 0"),
        "distinct_countries": one("SELECT COUNT(DISTINCT loc_key) FROM loc "
                                  "WHERE loc_key LIKE 'country:%'"),
        "findings": {c: n_issues(c) for c, (cat, _) in CODE_INFO.items()
                     if cat in ("consistency", "completeness")},
        "vocab_variants_by_property": dict(q("""SELECT path, COUNT(*) FROM issues
            WHERE code = 'VOCAB_VARIANT' GROUP BY path ORDER BY 2 DESC""")),
        "completeness_by_type": comp_list,
    }
    # ---- scorecard per source (author)
    urgent_list = ",".join(f"'{c}'" for c in sorted(URGENT_CODES))
    st.db.executescript(f"""
        CREATE TABLE src_obj AS
            SELECT l.id, l.type, l.cat, l.n_markings, l.missing_fields,
                   COALESCE(l.created_by, l.author_ext, '') AS author
            FROM latest l
            WHERE l.revoked = 0 AND (l.cat IN ('sdo', 'sro') OR l.author_ext IS NOT NULL)
              AND NOT (l.type = 'identity' AND l.created_by IS NULL
                       AND EXISTS (SELECT 1 FROM authors_used a WHERE a.id = l.id));
        CREATE UNIQUE INDEX src_obj_id ON src_obj (id);
        CREATE TABLE obj_issue AS
            SELECT object_id AS id, SUM(severity = 'error') AS e, SUM(severity = 'warning') AS w,
                   SUM(code IN ({urgent_list})) AS u,
                   MAX(severity = 'error' OR code IN ({urgent_list})) AS bad
            FROM issues WHERE object_id IS NOT NULL GROUP BY object_id;
        CREATE UNIQUE INDEX obj_issue_id ON obj_issue (id);
    """)
    sources = []
    for (s_author, s_name, s_n, s_mark_app, s_mark_ok, s_ind, s_ind_ok, s_comp_app, s_comp_ok,
         s_bad, s_urgent, s_errors, s_warnings) in q(f"""
            SELECT s.author,
                   CASE WHEN s.author = '' THEN '(no author)'
                        WHEN i.id IS NULL THEN '(author not in dataset)'
                        ELSE COALESCE(i.name, s.author) END,
                   COUNT(*),
                   SUM(s.cat IN {scope}), SUM(s.cat IN {scope} AND s.n_markings > 0),
                   SUM(s.type = 'indicator'),
                   SUM(ic.level IN ('direct', 'via_observable', 'sighting')),
                   SUM(s.missing_fields IS NOT NULL), SUM(s.missing_fields = ''),
                   SUM(COALESCE(oi.bad, 0)), SUM(COALESCE(oi.u, 0)),
                   SUM(COALESCE(oi.e, 0)), SUM(COALESCE(oi.w, 0))
            FROM src_obj s
            LEFT JOIN latest i ON i.id = s.author
            LEFT JOIN ind_context ic ON ic.id = s.id
            LEFT JOIN obj_issue oi ON oi.id = s.id
            GROUP BY s.author ORDER BY COUNT(*) DESC"""):
        scores = {"marking": pct(s_mark_ok, s_mark_app), "threat_context": pct(s_ind_ok or 0, s_ind),
                  "completeness": pct(s_comp_ok or 0, s_comp_app), "clean": pct(s_n - s_bad, s_n)}
        vals = [v for v in scores.values() if v is not None]
        sources.append({
            "source": s_name, "id": s_author or None, "objects": s_n, "indicators": s_ind,
            "scores_pct": scores, "score_pct": round(sum(vals) / len(vals), 1) if vals else None,
            "objects_with_errors_or_urgent": s_bad, "urgent_findings": s_urgent,
            "errors": s_errors, "warnings": s_warnings,
        })

    name_count = collections.Counter(x["source"] for x in sources)
    for x in sources:
        if name_count[x["source"]] > 1 and x["id"]:
            x["source"] = f"{x['source']} ({x['id'].split('--')[-1][:8]})"

    author_breakdown = q("""SELECT CASE WHEN l.created_by IS NULL THEN '(no author)'
                                        WHEN i.id IS NULL THEN '(author not in dataset)'
                                        ELSE COALESCE(i.name, l.created_by) END AS who, COUNT(*)
                            FROM latest l LEFT JOIN latest i ON i.id = l.created_by
                            WHERE l.cat IN ('sdo', 'sro') GROUP BY who ORDER BY 2 DESC""")

    dims = {
        "structure": pct(versions_total - struct_bad, versions_total),
        "marking": pct(mark_ok, mark_app),
        "author": pct(auth_ok, auth_app),
        "references": pct(refs_total - refs_missing, refs_total),
        "indicator_context": pct(ind_threat, ind_total),
        "uniqueness": pct(ov_objects - ov_bad, ov_objects),
        "consistency": pct(latest_total - cons_bad, latest_total),
        "completeness": pct(comp_ok, comp_app),
    }
    scored = [v for v in dims.values() if v is not None]
    overall = round(sum(scored) / len(scored), 1) if scored else None

    return {
        "tool": f"stix-data-quality {__version__}",
        "generated": datetime.now().astimezone().isoformat(timespec="seconds"),
        "inputs": list(files),
        "settings": {
            "marking_scope": args.marking_scope,
            "count_container_refs": args.count_container_refs,
            "complete_dataset": args.complete_dataset,
            "schema_validation": not args.skip_schema,
            "workers": args.workers,
            "stale_days": args.stale_days,
            "min_description": args.min_description,
            "boilerplate_min": args.boilerplate_min,
            "warninglists": getattr(args, "warninglist_sources", []),
            "language_check": (args.language if getattr(args, "language_state", "off") == "on"
                               else getattr(args, "language_state", "off")),
        },
        "runtime_seconds": round(elapsed, 1),
        "objects_per_second": round(versions_total / elapsed) if elapsed else None,
        "totals": {
            "objects_incl_versions": versions_total,
            "unique_objects": unique,
            "revoked": revoked,
            "patterns_checked": st.stats["patterns_checked"],
            "hashes_checked": st.stats["hashes_checked"],
            "ip_values_checked": st.stats["ip_values_checked"],
            "errors": errors,
            "warnings": warnings,
            "info": infos,
            "urgent_findings": one(
                f"SELECT COUNT(*) FROM issues WHERE code IN ({','.join('?' * len(URGENT_CODES))})",
                tuple(URGENT_CODES)),
            "recommendation_findings": one(
                f"SELECT COUNT(*) FROM issues WHERE code IN "
                f"({','.join('?' * len(RECOMMENDATION_CODES))})", tuple(RECOMMENDATION_CODES)),
            "objects_with_structural_errors": struct_bad,
            "objects_refused_by_strict_consumers": one("SELECT COUNT(*) FROM invalid_obj"),
            "objects_referencing_refused_objects": one(
                "SELECT COUNT(DISTINCT object_id) FROM issues WHERE code = 'REFERENCE_TO_INVALID_OBJECT'"),
        },
        "quality_scores_pct": dims,
        "overall_quality_pct": overall,
        "markings": {"applicable": mark_app, "with_marking": mark_ok,
                     "without_marking": mark_app - mark_ok,
                     "with_unresolved_marking": mark_unres,
                     "distribution": [{"id": i, "label": (f"{n} ({i.split('--')[-1][:8]})"
                                                         if label_count[n] > 1 else n),
                                        "objects": c} for i, n, c in markings],
                     "breakdown": breakdown,
                     "tlp_versions": {
                         "objects_tlp_1_0": one("SELECT COUNT(*) FROM obj_tlp_ver WHERE has10"),
                         "objects_tlp_2_0": one("SELECT COUNT(*) FROM obj_tlp_ver WHERE has20"),
                         "objects_both": one("SELECT COUNT(*) FROM obj_tlp_ver WHERE has10 AND has20")},
                     "combinations": [{"markings": k, "objects": v, "pct": pct(v, mark_app)}
                                      for k, v in combos.most_common(20)]},
        "authors": {"applicable": auth_app, "resolved": auth_ok, "missing": auth_missing,
                    "unresolved_or_invalid": auth_bad,
                    "top": [{"id": i, "name": n, "objects": c} for i, n, c in authors]},
        "references": {"total": refs_total, "missing": refs_missing,
                       "distinct_missing_targets": sum(r[1] for r in missing_by_type),
                       "missing_by_type": [{"type": t, "distinct_targets": d, "references": n}
                                           for t, d, n in missing_by_type],
                       "top_missing_targets": [{"id": t, "references": n}
                                               for t, n in missing_targets]},
        "indicators": {
            "active": ind_total,
            "contextless": ind_contextless,
            "thin_context": ind_thin,
            "threat_context": ind_threat,
            "weak_or_none_but_in_report": ind_contextless_in_container,
            "context_levels": {k: ind_levels.get(k, 0) for k in
                               ("direct", "via_observable", "sighting", "thin", "none")},
            "with_labels": ind_parts[0] or 0,
            "with_meaningful_description": ind_parts[1] or 0,
            "with_direct_threat_relationship": ind_parts[2] or 0,
            "with_threat_via_observable": ind_parts[3] or 0,
            "with_observable_link": ind_parts[4] or 0,
            "with_sighting": ind_parts[5] or 0,
            "in_report_or_grouping": ind_parts[6] or 0,
            "expired": ind_expired,
            "pattern_types": dict(ind_pattern_types),
            "age_since_last_update": {k: age.get(k, 0) for k in age_order if age.get(k)},
        },
        "confidence_indicators_relationships": {
            k: conf.get(k, 0) for k in ("missing", "0", "1-29", "30-69", "70-100")},
        "overlap": overlap,
        "consistency": consistency,
        "author_breakdown": [{"author": w, "objects": n} for w, n in author_breakdown],
        "sources": sources,
        "urgent_fixes": priority_table(URGENT_CODES),
        "recommendations": priority_table(RECOMMENDATION_CODES),
        "objects_by_type": dict(by_type),
        "sdo_without_relations": [{"type": t, "total": n, "without_relations": o}
                                  for t, n, o in sdo_orphans],
        "language": language_summary(st, args),
        "low_priority": priority_table(LOW_CODES),
        "issues_by_code": [{"code": c, "severity": s, "priority": code_priority(c),
                            "category": CODE_INFO.get(c, ("?",))[0],
                            "description": CODE_INFO.get(c, ("", ""))[1],
                            "count": n, "objects": o} for c, s, n, o in by_code],
    }
