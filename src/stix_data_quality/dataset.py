"""Dataset-wide checks: context, markings, references, urgent fixes and recommendations."""

import collections
import re
from datetime import datetime, timezone

from .codes import CODE_INFO, code_severity
from .consistency import consistency_checks
from .constants import (
    LEAK_SENSITIVE_TYPES,
    THREAT_TYPES,
    TLP_NAME,
    is_context_object,
    tlp_rank,
    type_category,
)
from .objects import parse_ts
from .overlap import overlap_checks


# --------------------------------------------------------------------------
# Dataset-wide (post-pass) checks
# --------------------------------------------------------------------------

def dataset_checks(st, args, log):
    db = st.db
    ref_sev = "error" if args.complete_dataset else "warning"
    db.commit()

    log("Building indexes and latest versions...")
    db.executescript("""
        CREATE INDEX objects_idv ON objects (id, version);
        CREATE TABLE latest AS
            SELECT o.* FROM objects o
            JOIN (SELECT id, MAX(version) AS v FROM objects GROUP BY id) m
              ON o.id = m.id AND o.version = m.v
            GROUP BY o.id;
        CREATE UNIQUE INDEX latest_id ON latest (id);
        CREATE TABLE lrefs AS
            SELECT DISTINCT r.src_id, l.type AS src_type, l.revoked AS src_revoked,
                   l.file, l.pos, r.path, r.target
            FROM refs r JOIN latest l ON l.id = r.src_id AND l.version = r.src_version;
        CREATE INDEX lrefs_target ON lrefs (target);
        CREATE INDEX lrefs_path ON lrefs (path);
        CREATE INDEX lrefs_src ON lrefs (src_id, path);
    """)

    log("Duplicates and version conflicts...")
    rows = st.q("""SELECT id, MIN(type), MIN(cat), version, COUNT(*), COUNT(DISTINCT digest),
                          MIN(file), MIN(pos)
                   FROM objects GROUP BY id, version HAVING COUNT(*) > 1""")
    for oid, kind, cat, version, n, ndig, f, p in rows:
        if ndig == 1:
            st.add_issues([("warning", "DUPLICATE_OBJECT", oid, kind, f, p, "id/modified",
                            f"Identical object occurs {n} times")])
        elif cat == "sco" and not version:
            st.add_issues([("warning", "SCO_CONTENT_DIFFERS", oid, kind, f, p, "id",
                            f"{n} variants with different content ({ndig} unique)")])
        else:
            st.add_issues([("error", "VERSION_CONFLICT", oid, kind, f, p, "id/modified",
                            f"{n} objects with same id+modified, {ndig} different contents")])

    log("Markings...")
    scope = "('sdo','sro')" if args.marking_scope == "sdo-sro" else "('sdo','sro','sco')"
    db.execute(f"""INSERT INTO issues
        SELECT 'warning', 'MARKING_MISSING', id, type, file, pos, 'object_marking_refs',
               'No object_marking_refs or granular_markings'
        FROM latest WHERE n_markings = 0 AND cat IN {scope}""")
    db.execute("""INSERT INTO issues
        SELECT 'warning', 'MARKING_UNRESOLVED', r.src_id, r.src_type, r.file, r.pos, r.path,
               'Marking not found in dataset: ' || r.target
        FROM lrefs r
        WHERE r.path IN ('object_marking_refs', 'granular_markings.marking_ref')
          AND NOT EXISTS (SELECT 1 FROM latest l WHERE l.id = r.target)
          AND NOT EXISTS (SELECT 1 FROM external e WHERE e.id = r.target)""")

    log("Authors...")
    db.executescript("""
        CREATE TABLE authors_used AS SELECT DISTINCT created_by AS id FROM latest
            WHERE created_by IS NOT NULL;
        CREATE UNIQUE INDEX authors_used_id ON authors_used (id);
    """)
    # identities that are themselves used as author are the root of the chain
    db.execute("""INSERT INTO issues
        SELECT 'warning', 'AUTHOR_MISSING', id, type, file, pos, 'created_by_ref',
               'No created_by_ref (author unknown)'
        FROM latest l WHERE created_by IS NULL AND cat IN ('sdo','sro')
          AND NOT (type = 'identity' AND EXISTS (SELECT 1 FROM authors_used a WHERE a.id = l.id))""")
    db.execute("""INSERT INTO issues
        SELECT 'warning', 'AUTHOR_NOT_IDENTITY', id, type, file, pos, 'created_by_ref',
               'created_by_ref does not point to an identity: ' || created_by
        FROM latest WHERE created_by IS NOT NULL AND created_by NOT LIKE 'identity--%'""")
    db.execute("""INSERT INTO issues
        SELECT 'warning', 'AUTHOR_UNRESOLVED', l.id, l.type, l.file, l.pos, 'created_by_ref',
               'Author not found in dataset: ' || l.created_by
        FROM latest l WHERE l.created_by LIKE 'identity--%'
          AND NOT EXISTS (SELECT 1 FROM latest i WHERE i.id = l.created_by)""")

    log("Relationships and indicator context...")
    db.create_function(
        "is_threat_type", 1,
        lambda x: 1 if isinstance(x, str) and x.split("--", 1)[0] in THREAT_TYPES else 0,
        deterministic=True)
    db.create_function(
        "is_observable", 1,
        lambda x: 1 if isinstance(x, str) and (x.startswith("observed-data--")
                                               or type_category(x) == "sco") else 0,
        deterministic=True)
    db.executescript("""
        CREATE TABLE relcount AS
            SELECT target AS id, COUNT(*) AS n FROM lrefs
            WHERE src_revoked = 0 AND (
                (src_type = 'relationship' AND path IN ('source_ref', 'target_ref'))
             OR (src_type = 'sighting' AND path IN ('sighting_of_ref', 'observed_data_refs',
                                                   'where_sighted_refs')))
            GROUP BY target;
        CREATE UNIQUE INDEX relcount_id ON relcount (id);
        CREATE TABLE contcount AS
            SELECT target AS id, COUNT(*) AS n FROM lrefs
            WHERE src_revoked = 0 AND src_type IN ('report','grouping','note','opinion')
              AND path = 'object_refs'
            GROUP BY target;
        CREATE UNIQUE INDEX contcount_id ON contcount (id);

        -- undirected edges of all active relationships
        CREATE TABLE edges AS
            SELECT s.target AS a, t.target AS b FROM lrefs s
            JOIN lrefs t ON t.src_id = s.src_id AND t.path = 'target_ref'
            WHERE s.src_type = 'relationship' AND s.path = 'source_ref' AND s.src_revoked = 0;
        INSERT INTO edges SELECT b, a FROM edges;
        CREATE INDEX edges_a ON edges (a);

        -- objects linked to a (non-revoked) threat object
        CREATE TABLE threat_links AS
            SELECT DISTINCT e.a AS id, e.b AS threat FROM edges e
            LEFT JOIN latest t ON t.id = e.b
            WHERE is_threat_type(e.b) = 1 AND COALESCE(t.revoked, 0) = 0;
        CREATE INDEX threat_links_id ON threat_links (id);

        CREATE TABLE act_ind AS SELECT id FROM latest WHERE type = 'indicator' AND revoked = 0;
        CREATE UNIQUE INDEX act_ind_id ON act_ind (id);

        -- (1) direct relationship indicator <-> threat object
        CREATE TABLE ind_direct AS
            SELECT tl.id, COUNT(DISTINCT tl.threat) AS n FROM threat_links tl
            JOIN act_ind i ON i.id = tl.id GROUP BY tl.id;
        CREATE UNIQUE INDEX ind_direct_id ON ind_direct (id);

        -- observables (SCO / observed-data) the indicator is linked to
        CREATE TABLE ind_obs AS
            SELECT DISTINCT e.a AS id, e.b AS obs FROM edges e
            JOIN act_ind i ON i.id = e.a
            LEFT JOIN latest o ON o.id = e.b
            WHERE is_observable(e.b) = 1 AND COALESCE(o.revoked, 0) = 0;
        CREATE INDEX ind_obs_id ON ind_obs (id);

        -- (2) one hop: indicator -> observable -> threat object
        CREATE TABLE ind_via_obs AS
            SELECT io.id, COUNT(DISTINCT tl.threat) AS n FROM ind_obs io
            JOIN threat_links tl ON tl.id = io.obs GROUP BY io.id;
        CREATE UNIQUE INDEX ind_via_obs_id ON ind_via_obs (id);

        CREATE TABLE ind_sight AS
            SELECT target AS id, COUNT(*) AS n FROM lrefs
            WHERE src_type = 'sighting' AND src_revoked = 0 AND path = 'sighting_of_ref'
            GROUP BY target;
        CREATE UNIQUE INDEX ind_sight_id ON ind_sight (id);
    """)
    weak_cont = "OR c.n > 0" if args.count_container_refs else ""
    db.executescript(f"""
        CREATE TABLE ind_context AS
            SELECT l.id, l.file, l.pos, l.has_labels, l.has_desc,
                   COALESCE(d.n, 0) AS n_direct, COALESCE(v.n, 0) AS n_via_obs,
                   (SELECT COUNT(*) FROM ind_obs io WHERE io.id = l.id) AS n_obs,
                   COALESCE(sg.n, 0) AS n_sight, COALESCE(c.n, 0) AS n_cont,
                   CASE WHEN d.n > 0 THEN 'direct'
                        WHEN v.n > 0 THEN 'via_observable'
                        WHEN sg.n > 0 THEN 'sighting'
                        WHEN l.has_labels = 1 OR l.has_desc = 1 {weak_cont} THEN 'thin'
                        ELSE 'none' END AS level,
                   l.valid_until, l.pattern_type, l.version AS modified
            FROM latest l
            LEFT JOIN ind_direct d ON d.id = l.id
            LEFT JOIN ind_via_obs v ON v.id = l.id
            LEFT JOIN ind_sight sg ON sg.id = l.id
            LEFT JOIN contcount c ON c.id = l.id
            WHERE l.type = 'indicator' AND l.revoked = 0;
    """)

    def no_threat(n_obs):
        return (f"no relationship to a threat object, directly or via its {n_obs} linked "
                f"observable(s)" if n_obs else
                "no relationship to a threat object and no linked observable")

    rows = []
    for oid, f, p, lab, desc, n_obs, n_cont, level in st.q(
            """SELECT id, file, pos, has_labels, has_desc, n_obs, n_cont, level
               FROM ind_context WHERE level IN ('none', 'thin')"""):
        cont = f" (contained in {n_cont} report/grouping/note(s))" if n_cont else ""
        if level == "none":
            rows.append(("warning", "INDICATOR_CONTEXTLESS", oid, "indicator", f, p, "context",
                         f"No context: {no_threat(n_obs)}, no sighting, no labels and no "
                         f"meaningful description{cont}"))
        else:
            weak = [x for x, ok in (("labels", lab), ("description", desc),
                                    (f"in {n_cont} report(s)", n_cont and
                                     args.count_container_refs)) if ok]
            rows.append(("warning", "INDICATOR_THIN_CONTEXT", oid, "indicator", f, p, "context",
                         f"Only weak context ({', '.join(weak)}): {no_threat(n_obs)}, "
                         f"no sighting" + ("" if args.count_container_refs else cont)))
    st.add_issues(rows)

    urgent_and_recommendation_checks(st, args, log)
    overlap_checks(st, args, log)
    consistency_checks(st, args, log)

    log("Missing references...")
    db.execute(f"""INSERT INTO issues
        SELECT '{ref_sev}',
               CASE WHEN r.src_type = 'relationship' AND r.path IN ('source_ref','target_ref')
                    THEN 'RELATIONSHIP_DANGLING' ELSE 'REFERENCE_MISSING' END,
               r.src_id, r.src_type, r.file, r.pos, r.path,
               'References object not in dataset: ' || r.target
        FROM lrefs r
        WHERE r.path NOT IN ('created_by_ref', 'object_marking_refs',
                             'granular_markings.marking_ref')
          AND NOT EXISTS (SELECT 1 FROM latest l WHERE l.id = r.target)
          AND NOT EXISTS (SELECT 1 FROM external e WHERE e.id = r.target)""")
    log("References to invalid objects...")
    struct = tuple(c for c, (cat, _) in CODE_INFO.items() if cat == "structure")
    db.execute(f"""CREATE TABLE invalid_obj AS
        SELECT i.object_id AS id, MIN(i.code) AS code FROM issues i
        JOIN latest l ON l.id = i.object_id AND l.file = i.file AND l.pos = i.pos
        WHERE i.severity = 'error' AND i.code IN ({','.join('?' * len(struct))})
        GROUP BY i.object_id""", struct)
    db.execute("CREATE UNIQUE INDEX invalid_obj_id ON invalid_obj (id)")
    db.execute("""INSERT INTO issues
        SELECT 'warning', 'REFERENCE_TO_INVALID_OBJECT', r.src_id, r.src_type, r.file, r.pos, r.path,
               'References ' || r.target || ', which has STIX errors (' || v.code || '). Strict '
               || 'consumers (OpenTAXII, the stix2 library) refuse that object, so this reference '
               || 'would point to nothing'
        FROM lrefs r JOIN invalid_obj v ON v.id = r.target
        WHERE r.src_revoked = 0 AND NOT EXISTS (SELECT 1 FROM invalid_obj w WHERE w.id = r.src_id)""")
    db.execute("CREATE INDEX issues_code ON issues (code)")
    db.commit()


def urgent_and_recommendation_checks(st, args, log):
    db = st.db
    db.create_function("tlp_rank", 1, tlp_rank, deterministic=True)
    db.create_function("type_category", 1, type_category, deterministic=True)
    db.create_function("is_context_object", 1, is_context_object, deterministic=True)
    now = datetime.now(timezone.utc)
    now_s = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def insert(rows):
        st.add_issues([(code_severity(r[0]),) + tuple(r) for r in rows])

    log("Per-object findings for latest versions...")
    db.execute("""INSERT INTO issues
        SELECT d.severity, d.code, d.object_id, d.object_type, d.file, d.pos, d.path, d.message
        FROM deferred d JOIN latest l ON l.id = d.object_id AND l.file = d.file AND l.pos = d.pos
        WHERE l.revoked = 0""")

    # ---- (2) markings ------------------------------------------------------
    log("TLP consistency...")
    db.executescript("""
        CREATE TABLE obj_tlp AS
            SELECT r.src_id AS id, MIN(r.src_type) AS type, MIN(r.file) AS file,
                   MIN(r.pos) AS pos, MIN(r.src_revoked) AS revoked,
                   COUNT(DISTINCT tlp_rank(COALESCE(m.name, e.label))) AS n_tlp,
                   MAX(tlp_rank(COALESCE(m.name, e.label))) AS rank,
                   COUNT(COALESCE(m.name, e.label)) AS n_resolved,
                   GROUP_CONCAT(DISTINCT COALESCE(m.name, e.label)) AS labels
            FROM lrefs r
            LEFT JOIN latest m ON m.id = r.target
            LEFT JOIN external e ON e.id = r.target
            WHERE r.path = 'object_marking_refs'
            GROUP BY r.src_id;
        CREATE UNIQUE INDEX obj_tlp_id ON obj_tlp (id);
    """)
    insert(("MARKING_MULTIPLE_TLP", i, t, f, p, "object_marking_refs",
            f"Conflicting TLP levels: {labels}")
           for i, t, f, p, labels in st.q(
               """SELECT id, type, file, pos, labels FROM obj_tlp
                  WHERE n_tlp > 1 AND revoked = 0"""))
    insert(("MARKING_NO_TLP", i, t, f, p, "object_marking_refs",
            f"Markings present but no TLP: {labels}")
           for i, t, f, p, labels in st.q(
               """SELECT id, type, file, pos, labels FROM obj_tlp
                  WHERE n_tlp = 0 AND n_resolved > 0 AND revoked = 0
                    AND type <> 'marking-definition'"""))
    insert(("MARKING_RELATIONSHIP_LEAK", rid, "relationship", f, p, "object_marking_refs",
            f"Relationship is TLP:{TLP_NAME[rr]} but "
            + (f"source {src} is TLP:{TLP_NAME[sr]}" if (sr if sr is not None else -1)
               >= (tr if tr is not None else -1) else f"target {tgt} is TLP:{TLP_NAME[tr]}"))
           for rid, f, p, rr, sr, tr, src, tgt in st.q(
               """SELECT r.id, r.file, r.pos, rt.rank, s_t.rank, t_t.rank, s.target, t.target
                  FROM latest r
                  JOIN obj_tlp rt ON rt.id = r.id
                  JOIN lrefs s ON s.src_id = r.id AND s.path = 'source_ref'
                  JOIN lrefs t ON t.src_id = r.id AND t.path = 'target_ref'
                  LEFT JOIN obj_tlp s_t ON s_t.id = s.target
                  LEFT JOIN obj_tlp t_t ON t_t.id = t.target
                  WHERE r.type = 'relationship' AND r.revoked = 0 AND rt.rank IS NOT NULL
                    AND MAX(COALESCE(s_t.rank, -1), COALESCE(t_t.rank, -1)) > rt.rank"""))
    leak_types = ",".join(f"'{t}'" for t in LEAK_SENSITIVE_TYPES)
    insert(("MARKING_CONTAINER_MISMATCH", oid, otype, f, p, "object_marking_refs",
            f"Object is TLP:{TLP_NAME[orank]} but sits in {n} report/grouping(s) up to "
            f"TLP:{TLP_NAME[crank]} (e.g. {cid})")
           for oid, otype, f, p, orank, crank, n, cid in st.q(
               f"""SELECT o.id, o.type, o.file, o.pos, ot.rank, MAX(ct.rank), COUNT(*),
                          MIN(c.src_id)
                   FROM lrefs c
                   JOIN obj_tlp ct ON ct.id = c.src_id
                   JOIN obj_tlp ot ON ot.id = c.target
                   JOIN latest o ON o.id = c.target
                   WHERE c.src_type IN ('report', 'grouping') AND c.path = 'object_refs'
                     AND c.src_revoked = 0 AND o.revoked = 0
                     AND ct.rank IS NOT NULL AND ot.rank IS NOT NULL AND ot.rank < ct.rank
                     AND (o.type IN ({leak_types}) OR o.cat = 'sco')
                   GROUP BY o.id"""))

    # ---- (3) freshness -----------------------------------------------------
    log("Indicator freshness...")
    insert(("INDICATOR_EXPIRED", i, "indicator", f, p, "valid_until",
            f"valid_until {vu[:10]} passed {(now - parse_ts(vu)).days} days ago")
           for i, f, p, vu in st.q(
               """SELECT id, file, pos, valid_until FROM ind_context
                  WHERE valid_until IS NOT NULL AND valid_until < ?""", (now_s,)))
    cutoff = datetime.fromtimestamp(now.timestamp() - args.stale_days * 86400, timezone.utc)
    insert(("INDICATOR_STALE", i, "indicator", f, p, "modified",
            f"No valid_until and last modified {mod[:10]} "
            f"({(now - parse_ts(mod)).days} days ago)")
           for i, f, p, mod in st.q(
               """SELECT id, file, pos, modified FROM ind_context
                  WHERE valid_until IS NULL AND modified <> '' AND modified < ?""",
               (cutoff.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),)))

    # ---- (6) relationships to revoked objects ------------------------------
    log("Relationship validity...")
    insert(("RELATIONSHIP_TO_REVOKED", r, rt, f, p, path, f"{path} {tgt} is revoked")
           for r, rt, f, p, path, tgt in st.q(
               """SELECT r.src_id, r.src_type, r.file, r.pos, r.path, r.target
                  FROM lrefs r JOIN latest t ON t.id = r.target
                  WHERE r.src_type IN ('relationship', 'sighting') AND r.src_revoked = 0
                    AND t.revoked = 1
                    AND r.path IN ('source_ref', 'target_ref', 'sighting_of_ref')"""))

    # ---- recommendations ---------------------------------------------------
    log("Duplicates, labels, descriptions and reports...")
    db.executescript("""
        CREATE TABLE lnames AS
            SELECT DISTINCT n.id, n.type, n.norm, n.original, l.file, l.pos
            FROM names n JOIN latest l ON l.id = n.id AND l.version = n.version
            WHERE l.revoked = 0;
        CREATE TABLE dup_names AS
            SELECT type, norm, COUNT(DISTINCT id) AS n FROM lnames
            GROUP BY type, norm HAVING COUNT(DISTINCT id) > 1;
    """)
    insert(("DUPLICATE_ENTITY_NAME", i, t, f, p, "name/aliases",
            f"Name/alias {names} also used by {n - 1} other {t} object(s)")
           for i, t, f, p, names, n in st.q(
               """SELECT ln.id, ln.type, MIN(ln.file), MIN(ln.pos),
                         GROUP_CONCAT(DISTINCT '"' || ln.original || '"'), MAX(d.n)
                  FROM lnames ln JOIN dup_names d ON d.type = ln.type AND d.norm = ln.norm
                  GROUP BY ln.id, ln.type"""))

    groups = collections.defaultdict(list)
    for label, n in st.q("""SELECT b.label, COUNT(DISTINCT b.id) FROM labels b
                            JOIN latest l ON l.id = b.id AND l.version = b.version
                            WHERE l.revoked = 0 GROUP BY b.label"""):
        groups[re.sub(r"[^a-z0-9]", "", label.lower())].append((n, label))
    insert(("LABEL_VARIANTS", None, None, None, 0, "labels",
            "Variants: " + ", ".join(f'"{lab}" ({n:,})' for n, lab in sorted(v, reverse=True)))
           for key, v in groups.items() if key and len(v) > 1)

    insert(("DESCRIPTION_BOILERPLATE", None, None, None, 0, "description",
            f"Identical description on {n:,} objects ({types}): \"{text}\"")
           for n, types, text in st.q(
               """SELECT COUNT(*), GROUP_CONCAT(DISTINCT type), MIN(desc_text) FROM latest
                  WHERE revoked = 0 AND desc_key IS NOT NULL AND cat IN ('sdo', 'sro')
                  GROUP BY desc_key HAVING COUNT(*) >= ?""", (args.boilerplate_min,)))

    insert(("REPORT_EMPTY", i, t, f, p, "object_refs", f"{t} has no object_refs")
           for i, t, f, p in st.q(
               """SELECT l.id, l.type, l.file, l.pos FROM latest l
                  WHERE l.type IN ('report', 'grouping') AND l.revoked = 0
                    AND NOT EXISTS (SELECT 1 FROM lrefs r WHERE r.src_id = l.id
                                    AND r.path = 'object_refs')"""))
    insert(("REPORT_OBSERVABLES_ONLY", i, t, f, p, "object_refs",
            f"{n} referenced objects, none of them threat context "
            "(no indicator, malware, actor, TTP, campaign, vulnerability, ...)")
           for i, t, f, p, n in st.q(
               """SELECT src_id, src_type, MIN(file), MIN(pos), COUNT(*) FROM lrefs
                  WHERE src_type IN ('report', 'grouping') AND path = 'object_refs'
                    AND src_revoked = 0
                  GROUP BY src_id HAVING SUM(is_context_object(target)) = 0"""))
