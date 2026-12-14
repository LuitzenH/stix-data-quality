"""Overlap and multihash checks: value normalisation, deterministic SCO IDs, duplicates."""

import ast
import ipaddress
import json
import re
import urllib.parse
import uuid

from .codes import code_severity
from .constants import HEX
from .objects import short_hash


# --------------------------------------------------------------------------
# Overlap and hash helpers (worker side)
# --------------------------------------------------------------------------

# Hash algorithm names as used in STIX 2.1 (hashing-algorithm-ov), keyed by the
# name with every non-alphanumeric character removed: SHA256 / SHA-256 / 'SHA-256'.
HASH_ALG_CANON = {
    "MD5": "MD5", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
    "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA3224": "SHA3-224", "SHA3256": "SHA3-256",
    "SHA3384": "SHA3-384", "SHA3512": "SHA3-512", "SSDEEP": "SSDEEP", "TLSH": "TLSH",
}
# Algorithms whose values identify exactly one file (used for conflict checks).
CRYPTO_HASHES = {"MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512",
                 "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"}

# STIX 2.1 deterministic SCO identifiers (section 2.9): UUIDv5 in this namespace
# over the RFC 8785 canonical JSON of the ID-contributing properties. The
# property lists match the OASIS stix2 library (stix2 3.0.2, _id_contributing_properties).
SCO_ID_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
SCO_ID_PROPERTIES = {
    "artifact": ["hashes", "payload_bin"],
    "autonomous-system": ["number"],
    "directory": ["path"],
    "domain-name": ["value"],
    "email-addr": ["value"],
    "email-message": ["from_ref", "subject", "body"],
    "file": ["hashes", "name", "parent_directory_ref", "extensions"],
    "ipv4-addr": ["value"],
    "ipv6-addr": ["value"],
    "mac-addr": ["value"],
    "mutex": ["name"],
    "network-traffic": ["start", "end", "src_ref", "dst_ref", "src_port", "dst_port",
                        "protocols", "extensions"],
    "software": ["name", "cpe", "swid", "vendor", "version"],
    "url": ["value"],
    "user-account": ["account_type", "user_id", "account_login"],
    "windows-registry-key": ["key", "values"],
    "x509-certificate": ["hashes", "serial_number"],
}


def canon_hash_alg(name):
    raw = str(name).strip().strip("'\"")
    return HASH_ALG_CANON.get(re.sub(r"[^A-Za-z0-9]", "", raw).upper(), raw.upper())


def norm_hash_value(alg, value):
    value = str(value).strip()
    if alg == "SSDEEP":
        return value  # base64 alphabet: case-sensitive
    return value.lower() if alg in HASH_ALG_CANON.values() or HEX.fullmatch(value) else value


def canonical_json(value):
    """RFC 8785 (JCS) serialisation for the value types STIX SCO properties use."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def expected_sco_id(obj):
    """(expected deterministic id, canonical input) or (None, None)."""
    kind = obj.get("type")
    props = SCO_ID_PROPERTIES.get(kind)
    if not props:
        return None, None
    data = {}
    for key in props:
        if key not in obj or obj[key] is None:
            continue
        if key == "hashes":
            hashes = obj["hashes"]
            if not isinstance(hashes, dict) or not hashes:
                continue
            canon = {canon_hash_alg(k): v for k, v in hashes.items()}
            for pref in ("MD5", "SHA-1", "SHA-256", "SHA-512"):
                if pref in canon:
                    data["hashes"] = {pref: canon[pref]}
                    break
            else:
                first = next(iter(hashes))
                data["hashes"] = {canon_hash_alg(first): hashes[first]}
        else:
            data[key] = obj[key]
    if not data:
        return None, None  # spec: UUIDv4 when no ID-contributing property is present
    text = canonical_json(data)
    return f"{kind}--{uuid.uuid5(SCO_ID_NAMESPACE, text)}", text


def stix_literal(literal):
    try:
        value = ast.literal_eval(literal)
    except (SyntaxError, ValueError):
        value = literal.strip("'")
    return value if isinstance(value, str) else str(value)


def strip_ws_outside_quotes(text):
    out, quoted, escaped = [], False, False
    for ch in text:
        if quoted:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "'":
                quoted = False
        elif ch == "'":
            quoted = True
            out.append(ch)
        elif not ch.isspace():
            out.append(ch)
    return "".join(out)


def normalise_value(otype, path, value):
    """Normalised (path text, value) of a single comparison."""
    value = value.strip()
    if len(path) == 2 and path[0] == "hashes":
        alg = canon_hash_alg(path[1])
        return f"hashes.{alg}", norm_hash_value(alg, value)
    if path == ["value"]:
        if otype in ("ipv4-addr", "ipv6-addr"):
            try:
                net = ipaddress.ip_network(value, strict=False)
                return "value", (str(net.network_address) if net.prefixlen == net.max_prefixlen
                                 else str(net))
            except ValueError:
                return "value", value
        if otype in ("domain-name", "email-addr"):
            return "value", value.lower().rstrip(".")
        if otype == "url":
            try:
                parts = urllib.parse.urlsplit(value)
                host = (parts.hostname or "").rstrip(".")
                netloc = host + (f":{parts.port}" if parts.port else "")
                return "value", urllib.parse.urlunsplit(
                    (parts.scheme.lower(), netloc, parts.path, parts.query, parts.fragment))
            except ValueError:
                return "value", value
    return ".".join(path), value


def indicator_value_key(obj, info):
    """(key, display text) of an indicator, or (None, None)."""
    pattern, ptype = obj.get("pattern"), obj.get("pattern_type")
    if not isinstance(pattern, str):
        return None, None
    if (ptype == "stix" and info and len(info["comparisons"]) == 1
            and not info["observation_ops"] and not info["qualifiers"]
            and not info["comparison_ops"] and info["comparisons"][0][2] == "="):
        otype, path, _, literal = info["comparisons"][0]
        ptext, value = normalise_value(otype, path, stix_literal(literal))
        text = f"{otype}:{ptext} = {value}"
        return "v:" + short_hash(text), text[:300]
    # complex or non-STIX pattern: literal equality after removing whitespace
    return (f"p:{short_hash(f'{ptype}|{strip_ws_outside_quotes(pattern)}')}",
            " ".join(pattern.split())[:300])


def indicator_hashes(info):
    """[(alg, value)] when the pattern is a single hash or an OR-only multihash."""
    if not info or not info["comparisons"] or info["qualifiers"]:
        return None
    if not info["observation_ops"] <= {"OR"} or not info["comparison_ops"] <= {"OR"}:
        return None  # AND / FOLLOWEDBY: not a multihash
    pairs = set()
    for otype, path, op, literal in info["comparisons"]:
        if otype != "file" or op != "=" or len(path) != 2 or path[0] != "hashes":
            return None
        alg = canon_hash_alg(path[1])
        pairs.add((alg, norm_hash_value(alg, stix_literal(literal))))
    if len({alg for alg, _ in pairs}) != len(pairs):
        return None  # same algorithm twice: a list of files, not one file
    return sorted(pairs)


def file_hashes(obj):
    hashes = obj.get("hashes")
    if not isinstance(hashes, dict) or not hashes:
        return None
    pairs = set()
    for alg, value in hashes.items():
        if isinstance(value, str):
            alg = canon_hash_alg(alg)
            pairs.add((alg, norm_hash_value(alg, value)))
    if not pairs or len({alg for alg, _ in pairs}) != len(pairs):
        return None
    return sorted(pairs)


def overlap_checks(st, args, log):
    """Overlap (same value, different IDs) and hash redundancy/consistency.

    Everything is computed with SQLite tables, indexes and GROUP BY queries on
    the latest, non-revoked version of each object; Python only formats the
    findings that are found.
    """
    db = st.db

    def insert(rows):
        st.add_issues([(code_severity(r[0]),) + tuple(r) for r in rows])

    log("Overlap and duplicate values...")
    db.executescript("""
        CREATE TABLE ov AS
            SELECT id, type, file, pos, value_key, value_text,
                   COALESCE(created_by, author_ext, '') AS author
            FROM latest WHERE revoked = 0 AND value_key IS NOT NULL;
        CREATE INDEX ov_key ON ov (value_key, author);
        CREATE TABLE ov_same AS
            SELECT value_key, author, COUNT(DISTINCT id) AS n FROM ov
            GROUP BY value_key, author HAVING COUNT(DISTINCT id) > 1;
        CREATE UNIQUE INDEX ov_same_key ON ov_same (value_key, author);
        CREATE TABLE ov_src AS
            SELECT value_key, COUNT(DISTINCT author) AS n_src, COUNT(DISTINCT id) AS n_obj,
                   MIN(value_text) AS txt, MIN(type) AS type
            FROM ov GROUP BY value_key HAVING COUNT(DISTINCT author) > 1;
        CREATE UNIQUE INDEX ov_src_key ON ov_src (value_key);
    """)
    rows = []
    for oid, otype, f, p, text, author, n, other in st.q("""
            SELECT o.id, o.type, o.file, o.pos, o.value_text, o.author, s.n,
                   (SELECT MIN(x.id) FROM ov x WHERE x.value_key = o.value_key
                      AND x.author = o.author AND x.id <> o.id)
            FROM ov o JOIN ov_same s ON s.value_key = o.value_key AND s.author = o.author"""):
        who = "the same author" if author else "objects without an author"
        if otype == "indicator":
            rows.append(("INDICATOR_DUPLICATE", oid, otype, f, p, "pattern",
                         f"Same value as {n - 1} other indicator(s) from {who} "
                         f"(e.g. {other}): {text}"))
        else:
            rows.append(("SCO_DUPLICATE", oid, otype, f, p, "id",
                         f"Same ID-contributing properties as {n - 1} other {otype} object(s) "
                         f"from {who} (e.g. {other}): {text}"))
    insert(rows)
    insert(("VALUE_MULTIPLE_SOURCES", oid, otype, f, p, "created_by_ref",
            f"Reported by {n_src} sources in {n_obj} objects: {text}")
           for oid, otype, f, p, n_src, n_obj, text in st.q("""
               SELECT o.id, o.type, o.file, o.pos, s.n_src, s.n_obj, o.value_text
               FROM ov o JOIN ov_src s ON s.value_key = o.value_key"""))

    log("Hash redundancy and consistency...")
    crypto = ",".join(f"'{a}'" for a in sorted(CRYPTO_HASHES))
    db.executescript(f"""
        CREATE TABLE lhash AS
            SELECT DISTINCT h.id, h.kind, h.alg, h.val, h.n, h.is_multi
            FROM hashes h JOIN latest l ON l.id = h.id AND l.version = h.version
            WHERE l.revoked = 0;
        CREATE INDEX lhash_val ON lhash (kind, alg, val);
        CREATE INDEX lhash_id ON lhash (id);

        -- object whose hash set is a subset of a multihash object of the same kind
        CREATE TABLE covered AS
            SELECT oid, MIN(mid) AS mid, COUNT(*) AS n_cover FROM (
                SELECT o.id AS oid, m.id AS mid FROM lhash o
                JOIN lhash m ON m.kind = o.kind AND m.alg = o.alg AND m.val = o.val
                            AND m.id <> o.id AND m.is_multi = 1
                GROUP BY o.id, m.id
                HAVING COUNT(DISTINCT o.alg) = MAX(o.n)
                   AND (MAX(o.n) < MAX(m.n) OR o.id > m.id))
            GROUP BY oid;

        CREATE TABLE marks AS
            SELECT id, GROUP_CONCAT(target, ',') AS m FROM (
                SELECT DISTINCT src_id AS id, target FROM lrefs
                WHERE path = 'object_marking_refs' ORDER BY src_id, target)
            GROUP BY id;
        CREATE UNIQUE INDEX marks_id ON marks (id);

        -- same hash paired with different values of another algorithm
        CREATE TABLE hpairs AS
            SELECT a.id, a.alg AS alg1, a.val AS val1, b.alg AS alg2, b.val AS val2
            FROM lhash a JOIN lhash b ON b.id = a.id AND b.alg <> a.alg
            WHERE a.alg IN ({crypto}) AND b.alg IN ({crypto});
        CREATE INDEX hpairs_k ON hpairs (alg1, val1, alg2);
        CREATE TABLE hconf AS
            SELECT alg1, val1, alg2 FROM hpairs
            GROUP BY alg1, val1, alg2 HAVING COUNT(DISTINCT val2) > 1;
        CREATE UNIQUE INDEX hconf_k ON hconf (alg1, val1, alg2);
    """)

    rows = []
    for (oid, otype, f, p, mid, m_n, hashes, d_author, d_marks, d_valid, own_rel,
         m_rel) in st.q("""
            SELECT c.oid, o.type, o.file, o.pos, c.mid,
                   (SELECT MAX(n) FROM lhash WHERE id = c.mid),
                   (SELECT GROUP_CONCAT(alg || ' ' || substr(val, 1, 16), ', ')
                      FROM lhash WHERE id = c.oid),
                   COALESCE(o.created_by, o.author_ext, '') <> COALESCE(m.created_by, m.author_ext, ''),
                   COALESCE(om.m, '') <> COALESCE(mm.m, ''),
                   COALESCE(o.valid_from, '') <> COALESCE(m.valid_from, '')
                     OR COALESCE(o.valid_until, '') <> COALESCE(m.valid_until, ''),
                   COALESCE(r.n, 0), COALESCE(rm.n, 0)
            FROM covered c
            JOIN latest o ON o.id = c.oid JOIN latest m ON m.id = c.mid
            LEFT JOIN marks om ON om.id = c.oid LEFT JOIN marks mm ON mm.id = c.mid
            LEFT JOIN relcount r ON r.id = c.oid LEFT JOIN relcount rm ON rm.id = c.mid"""):
        diffs = [x for x, ok in (("author", d_author), ("markings", d_marks),
                                 ("valid_from/valid_until", d_valid)) if ok]
        if own_rel:
            diffs.append(f"own relationships ({own_rel}; multihash object has {m_rel})")
        rows.append(("HASH_COVERED_BY_MULTIHASH", oid, otype, f, p, "hashes",
                     f"{hashes} already in multihash object {mid} ({m_n} hashes). Merge, do not "
                     f"just delete: " + ("differs in " + ", ".join(diffs) if diffs
                                         else "no differences in author, markings, validity or "
                                              "relationships")))
    insert(rows)

    rows, seen = [], set()
    for oid, otype, f, p, alg1, val1, alg2, val2, other, other_val, n_conf in st.q("""
            SELECT p.id, l.type, l.file, l.pos, p.alg1, p.val1, p.alg2, p.val2,
                   (SELECT MIN(q.id) FROM hpairs q WHERE q.alg1 = p.alg1 AND q.val1 = p.val1
                      AND q.alg2 = p.alg2 AND q.val2 <> p.val2),
                   (SELECT MIN(q.val2) FROM hpairs q WHERE q.alg1 = p.alg1 AND q.val1 = p.val1
                      AND q.alg2 = p.alg2 AND q.val2 <> p.val2),
                   (SELECT COUNT(*) FROM hpairs x JOIN hconf y ON y.alg1 = x.alg1
                      AND y.val1 = x.val1 AND y.alg2 = x.alg2 WHERE x.id = p.id)
            FROM hpairs p
            JOIN hconf c ON c.alg1 = p.alg1 AND c.val1 = p.val1 AND c.alg2 = p.alg2
            JOIN latest l ON l.id = p.id
            ORDER BY p.id, p.alg1, p.alg2"""):
        if oid in seen:
            continue
        seen.add(oid)
        rows.append(("HASH_PAIRING_CONFLICT", oid, otype, f, p, "hashes",
                     f"{alg1} {val1} is paired with {alg2} {val2[:16]}… here, but with "
                     f"{alg2} {other_val[:16]}… in {other}"
                     + (f" ({n_conf} conflicting pairs in this object)" if n_conf > 1 else "")))
    insert(rows)
