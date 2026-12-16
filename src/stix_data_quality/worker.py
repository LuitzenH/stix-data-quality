"""Worker processes: all per-object checks for one batch of objects."""

import collections
import hashlib
import json
import re

from .codes import code_severity
from .consistency import (
    kill_chain_variant,
    CVE_RE,
    IsoData,
    build_vocabularies,
    completeness_missing,
    external_reference_checks,
    kill_chain_checks,
    location_checks,
    value_checks,
    vocab_checks,
)
from .constants import ATTACK_SOURCES, ENTITY_NAME_TYPES, MAC48, tlp_version, type_category
from .deps import ValidationOptions, stix_enums, validate_instance
from .objects import (
    check_dates,
    check_id,
    check_indicator,
    check_ip,
    check_nested_hashes,
    collect_refs,
    marking_label,
    norm_ts,
    object_category,
    short_hash,
)
from .overlap import (
    SCO_ID_PROPERTIES,
    expected_sco_id,
    file_hashes,
    indicator_hashes,
    indicator_value_key,
    normalise_value,
)
from .language import language_checks
from .pattern_paths import check_path
from .warninglists import false_positive_checks


def relationship_checks(obj, defer):
    src, tgt, rtype = obj.get("source_ref"), obj.get("target_ref"), obj.get("relationship_type")
    if not (isinstance(src, str) and isinstance(tgt, str) and isinstance(rtype, str)):
        return  # schema validator reports missing/invalid properties
    if src == tgt:
        defer("RELATIONSHIP_SELF", "source_ref/target_ref", f"{rtype} relationship to itself")
    # Same logic and table as the OASIS validator (check 202), which encodes the
    # relationship tables of the STIX 2.1 specification.
    s_type, t_type = src.split("--", 1)[0], tgt.split("--", 1)[0]
    # De-facto convention (OpenCTI and others): indicator based-on an SCO. The
    # spec only defines based-on -> observed-data; --strict-relationships flags it.
    if (s_type == "indicator" and rtype == "based-on" and type_category(tgt) == "sco"
            and not _CFG.get("strict_relationships")):
        return
    if rtype in stix_enums.COMMON_RELATIONSHIPS or s_type in stix_enums.NON_SDOS \
            or t_type in stix_enums.NON_SDOS:
        return
    table = stix_enums.RELATIONSHIPS
    if s_type not in table:
        msg = f"{s_type} is not a defined source for '{rtype}'"
    elif rtype not in table[s_type]:
        msg = f"'{rtype}' is not a defined relationship type for {s_type}"
    else:
        targets = table[s_type][rtype]
        targets = [targets] if isinstance(targets, str) else targets
        if t_type in targets:
            return
        msg = f"{s_type} --{rtype}--> {t_type} is not defined (allowed targets: {', '.join(targets)})"
    defer("RELATIONSHIP_TYPE_UNEXPECTED", "relationship_type", msg)


_SCHEMA_OPTS = None
_MUST_OPTS = None
_SKIP_SCHEMA = False
_CFG = {}
_ISO = None
_VOCAB = {}


# Validator best-practice codes that this tool checks itself, more precisely:
# 202 relationship-types -> RELATIONSHIP_TYPE_UNEXPECTED (accepts indicator based-on SCO)
# 277 countries / 278 administrative-area -> LOCATION_COUNTRY/ADMIN_AREA_INVALID (pycountry)
# 103 uuid-check (SCOs) -> SCO_ID_NOT_DETERMINISTIC
# 121 kill-chain-names (known chain names) -> KILL_CHAIN_NAME_VARIANT
_VALIDATOR_CODE_RE = re.compile(r"\{(\d+)\}")
_KILL_CHAIN_NAME_RE = re.compile(r"kill_chain_name '(.*)' should be all lowercase")


def validator_warning_wanted(text, obj, sco_id_checked):
    """False for validator warnings that duplicate a check of this tool."""
    m = _VALIDATOR_CODE_RE.search(text)
    code = m.group(1) if m else None
    if code == "202":
        return False
    # validator <= 3.3 reports the country check as {201} (oasis-open/cti-stix-validator#260)
    if code in ("277", "278") or "Location `country`" in text or "Location `administrative_area`" in text:
        return not _ISO.available
    if code == "103":
        return not sco_id_checked
    if code == "121":
        name = _KILL_CHAIN_NAME_RE.search(text)
        return not (name and kill_chain_variant(name.group(1)))
    return True


def _init_worker(skip_schema, cfg):
    global _SCHEMA_OPTS, _MUST_OPTS, _SKIP_SCHEMA, _CFG, _ISO, _VOCAB
    _SKIP_SCHEMA = skip_schema
    _CFG = cfg
    _ISO = IsoData()
    _VOCAB = build_vocabularies()
    if not skip_schema:
        # All best-practice checks stay on. Disabling any check (--disable) makes
        # stix2-validator <= 3.3 silently skip nine others (uuid-check,
        # extension checks, six vocabularies), so overlapping checks are filtered
        # from the results instead (see validator_warning_wanted).
        _SCHEMA_OPTS = ValidationOptions(strict=False, version="2.1")
        # MUST rules only: fallback when a best-practice check crashes
        _MUST_OPTS = ValidationOptions(strict=False, version="2.1", disabled=["all"])


def process_batch(file_no, batch):
    """Check a batch of (position, object).

    Returns (issues, objects, refs, stats, deferred, names, labels). Deferred
    issues are quality findings that only count for the latest version of an
    object; they are filtered in the dataset pass.
    """
    issues, objects, refs, deferred, names, labels_out = [], [], [], [], [], []
    hash_rows, ext_rows = [], []
    tlds = _CFG.get("tlds")
    stats = collections.Counter()
    wl = _CFG.get("warninglist")
    future_limit = _CFG.get("future_limit", "9999")
    min_desc = _CFG.get("min_description", 0)

    for pos, obj in batch:
        if not isinstance(obj, dict):
            issues.append(("error", "OBJECT_NOT_OBJECT", None, None, file_no, pos,
                           "objects[]", "Item is not a JSON object"))
            continue

        kind = obj.get("type")
        kind_s = kind if isinstance(kind, str) else None
        oid = obj.get("id") if isinstance(obj.get("id"), str) else None
        version = norm_ts(obj.get("modified")) or norm_ts(obj.get("created"))
        cat = object_category(kind, obj)

        def add(sev, code, path, msg, _oid=oid, _kind=kind_s, _pos=pos):
            issues.append((sev, code, _oid, _kind, file_no, _pos, path, str(msg)[:2000]))

        def defer(code, path, msg, _oid=oid, _kind=kind_s, _pos=pos, _ver=version):
            if _oid is not None:
                deferred.append((code_severity(code), code, _oid, _kind, file_no, _pos,
                                 path, str(msg)[:2000], _ver))

        stats["objects"] += 1
        check_id(obj, oid, add)
        check_dates(obj, add)
        check_nested_hashes(obj, add, stats)
        if kind in ("ipv4-addr", "ipv6-addr"):
            check_ip(obj.get("value"), 4 if kind == "ipv4-addr" else 6, add, stats,
                     "value", obj.get("defanged") is True)
        if kind == "mac-addr" and isinstance(obj.get("value"), str):
            if not MAC48.fullmatch(obj["value"]):
                add("error", "MAC_INVALID", "value", "MAC must be lowercase aa:bb:cc:dd:ee:ff")
        pattern_values, pattern_info = [], {}
        tlp_ver = None
        if kind == "indicator":
            pattern_values = check_indicator(obj, add, stats, pattern_info)
            false_positive_checks(pattern_values, defer, wl)
        if kind == "relationship":
            relationship_checks(obj, defer)

        if not _SKIP_SCHEMA:
            sco_id_checked = cat == "sco" and expected_sco_id(obj)[0] is not None
            try:
                result = validate_instance(obj, _SCHEMA_OPTS)
                for issue in getattr(result, "errors", []):
                    add("error", "STIX_SCHEMA", "schema", str(issue))
                for issue in getattr(result, "warnings", []):
                    if validator_warning_wanted(str(issue), obj, sco_id_checked):
                        add("warning", "STIX_BEST_PRACTICE", "schema", str(issue))
            except Exception as exc:  # noqa: BLE001
                # A best-practice check crashed (e.g. a property of the wrong type);
                # validate again with the MUST rules only, so the real error shows.
                failure = f"{type(exc).__name__}: {exc}"
                try:
                    result = validate_instance(obj, _MUST_OPTS)
                except Exception as exc2:  # noqa: BLE001
                    add("error", "SCHEMA_VALIDATOR_EXCEPTION", "schema",
                        f"Validator failed: {type(exc2).__name__}: {exc2}")
                else:
                    for issue in getattr(result, "errors", []):
                        add("error", "STIX_SCHEMA", "schema", str(issue))
                    add("warning", "VALIDATOR_CHECK_FAILED", "schema",
                        f"A best-practice check of the OASIS validator failed on this object "
                        f"({failure}); only the MUST rules were checked")

        if oid is None:
            continue

        # ---- recommendations evaluated per object (deferred to latest version)
        for field in ("created", "modified"):
            ts = norm_ts(obj.get(field))
            if ts and ts > future_limit:
                defer("TIMESTAMP_FUTURE", field, f"{field} = {obj.get(field)}")
        desc = obj.get("description")
        desc_clean = " ".join(desc.split()) if isinstance(desc, str) else ""
        if cat in ("sdo", "sro") and desc_clean and len(desc_clean) < min_desc:
            defer("DESCRIPTION_TOO_SHORT", "description",
                  f"{len(desc_clean)} characters: {desc_clean[:80]}")
        if kind in ("indicator", "relationship") and "confidence" not in obj:
            defer("CONFIDENCE_MISSING", "confidence", f"{kind} has no confidence")
        ext = obj.get("external_references")
        has_ext = isinstance(ext, list) and len(ext) > 0
        if kind in ("report", "indicator", "vulnerability") and not has_ext:
            defer("EXTERNAL_REFERENCES_MISSING", "external_references",
                  f"{kind} has no external_references")
        if kind == "attack-pattern":
            has_attack = has_ext and any(
                isinstance(r, dict) and r.get("source_name") in ATTACK_SOURCES
                and r.get("external_id") for r in ext)
            if not has_attack:
                defer("ATTACK_ID_MISSING", "external_references",
                      "No external reference with source_name mitre-attack and external_id")
        if kind == "indicator":
            if not obj.get("indicator_types"):
                defer("INDICATOR_NO_TYPES", "indicator_types", "indicator_types missing or empty")
            if not obj.get("kill_chain_phases"):
                defer("INDICATOR_NO_KILL_CHAIN", "kill_chain_phases",
                      "kill_chain_phases missing or empty")

        digest = hashlib.sha256(json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")).hexdigest()
        created_by = obj.get("created_by_ref")
        omr = obj.get("object_marking_refs")
        n_markings = (len(omr) if isinstance(omr, list) else 0) + \
            (1 if obj.get("granular_markings") else 0)
        labels = obj.get("labels")
        name = None
        if kind == "identity":
            name = obj.get("name") if isinstance(obj.get("name"), str) else None
        elif kind == "marking-definition":
            name = marking_label(obj)
            tlp_ver = tlp_version(obj)
        conf = obj.get("confidence")
        pattern = obj.get("pattern") if kind == "indicator" else None
        pattern_key = (short_hash(f"{obj.get('pattern_type')}|{' '.join(pattern.split())}")
                       if isinstance(pattern, str) else None)

        has_desc = 1 if desc_clean else 0
        if kind == "indicator" and desc_clean:
            # For indicator context a description only counts when it explains
            # something: long enough and not just the pattern, name or value.
            norm = lambda x: " ".join(str(x).split()).lower().strip("'\"[] ")  # noqa: E731
            trivial = {norm(v) for _, v in pattern_values}
            trivial.update(norm(x) for x in (obj.get("pattern"), obj.get("name")) if x)
            if len(desc_clean) < min_desc or norm(desc_clean) in trivial:
                has_desc = 0

        # ---- overlap: normalised value key, SCO determinism, hash members
        value_key = value_text = None
        hash_pairs, hash_kind = None, None
        if kind == "indicator":
            value_key, value_text = indicator_value_key(obj, pattern_info.get("info"))
            if obj.get("pattern_type") == "stix":
                hash_pairs, hash_kind = indicator_hashes(pattern_info.get("info")), "indicator"
        elif cat == "sco":
            expected, canon_text = expected_sco_id(obj)
            if expected:
                shown_value = (obj["value"] if SCO_ID_PROPERTIES[kind] == ["value"]
                               and isinstance(obj.get("value"), str) else canon_text)
                value_key, value_text = "s:" + expected, f"{kind}: {shown_value}"[:300]
                if oid != expected:
                    defer("SCO_ID_NOT_DETERMINISTIC", "id",
                          f"ID is not the UUIDv5 of its ID-contributing properties "
                          f"(expected {expected})")
            if kind == "file":
                hash_pairs, hash_kind = file_hashes(obj), "file"
        if hash_pairs:
            for alg, val in hash_pairs:
                hash_rows.append((oid, version, hash_kind, alg, val, len(hash_pairs),
                                  1 if len(hash_pairs) > 1 else 0))
        author_ext = obj.get("x_opencti_created_by_ref")

        # ---- consistency and completeness
        loc_key = loc_name = cmp_text = None
        if kind == "location":
            loc_key, loc_name = location_checks(obj, add, defer, _ISO, _SKIP_SCHEMA)
        vocab_checks(obj, defer, _VOCAB)
        for src in external_reference_checks(obj, defer):
            ext_rows.append((oid, version, src))
        if kind == "vulnerability" and isinstance(obj.get("name"), str) \
                and CVE_RE.fullmatch(obj["name"].strip().upper()):
            refs_ = obj.get("external_references") or []
            if not any(isinstance(r, dict) and str(r.get("source_name", "")).lower() == "cve"
                       and r.get("external_id") for r in refs_):
                defer("VULN_CVE_REFERENCE_MISSING", "external_references",
                      f"name {obj['name']} looks like a CVE, but there is no external "
                      f"reference with source_name 'cve'")
        kill_chain_checks(obj, defer, _SKIP_SCHEMA)
        if kind in ("domain-name", "email-addr", "url"):
            value_checks(kind, obj.get("value"), "value", defer, tlds,
                         defanged=obj.get("defanged") is True)
        if kind == "autonomous-system":
            num = obj.get("number")
            if not isinstance(num, int) or isinstance(num, bool) or not 0 <= num <= 4294967295:
                defer("OBSERVABLE_ASN_INVALID", "number", f"{num!r} is not a valid AS number")
        if kind == "indicator":
            info = pattern_info.get("info") or {}
            seen_paths = set()
            for otype, ppath, _op, _lit in info.get("comparisons", ()):
                key = (otype, tuple(p for p in ppath if isinstance(p, (str, int))))
                if key in seen_paths:
                    continue
                seen_paths.add(key)
                hit = check_path(otype, ppath)
                if hit:
                    defer(hit[0], "pattern", hit[1])
            for path, val in pattern_values:
                low = path.lower()
                if low in ("domain-name:value", "email-addr:value", "url:value"):
                    value_checks(low.split(":")[0], val, f"pattern:{path}", defer, tlds)
            if value_key and value_key.startswith("v:"):
                cmp_text = value_text
        elif kind in ("ipv4-addr", "ipv6-addr", "domain-name", "url", "email-addr") \
                and isinstance(obj.get("value"), str):
            ptext, nval = normalise_value(kind, ["value"], obj["value"])
            cmp_text = f"{kind}:{ptext} = {nval}"
        missing = completeness_missing(obj)
        if missing:
            defer("INCOMPLETE_OBJECT", ",".join(missing), "missing: " + ", ".join(missing))

        objects.append((
            oid, kind_s, cat, version, digest, file_no, pos,
            created_by if isinstance(created_by, str) else None,
            n_markings,
            has_desc,
            1 if isinstance(labels, list) and labels else 0,
            1 if obj.get("revoked") is True else 0,
            norm_ts(obj.get("valid_until")) or None,
            obj.get("pattern_type") if kind == "indicator" else None,
            name,
            conf if isinstance(conf, int) and not isinstance(conf, bool) else None,
            pattern_key,
            short_hash(desc_clean.lower()) if len(desc_clean) >= 1 else None,
            desc_clean[:120] if desc_clean else None,
            value_key, value_text,
            norm_ts(obj.get("valid_from")) or None,
            author_ext if isinstance(author_ext, str) and cat == "sco" else None,
            cmp_text,
            obj.get("relationship_type") if kind == "relationship" else None,
            loc_key, loc_name,
            None if missing is None else ",".join(missing),
            tlp_ver,
        ))
        for path, target in collect_refs(obj):
            refs.append((oid, version, path, target))
        if kind in ENTITY_NAME_TYPES:
            candidates = [obj.get("name")]
            for key in ("aliases", "x_mitre_aliases"):
                if isinstance(obj.get(key), list):
                    candidates.extend(obj[key])
            seen = set()
            for cand in candidates:
                if isinstance(cand, str) and cand.strip():
                    norm = " ".join(cand.lower().split())
                    if norm not in seen:
                        seen.add(norm)
                        names.append((oid, version, kind, norm, cand.strip()[:200]))
        if isinstance(labels, list):
            for lab in {x for x in labels if isinstance(x, str) and x.strip()}:
                labels_out.append((oid, version, lab.strip()[:200]))
        if _CFG.get("language"):
            language_checks(obj, defer, stats, _CFG["language"])

    return issues, objects, refs, stats, deferred, names, labels_out, hash_rows, ext_rows
