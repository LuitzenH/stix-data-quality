"""Per-object structural checks: timestamps, IDs, hashes, IPs, patterns, references."""

import ast
import hashlib
import ipaddress
import re
import uuid
from datetime import datetime, timezone

from .constants import (
    HASH_KEY,
    HEX,
    HEX_LENGTHS,
    INDEX_SUFFIX,
    LOOKS_LIKE_ID,
    META_TYPES,
    PATTERN_COMPARE,
    PATTERN_HASH_KEY,
    PATTERN_IN,
    SDO_TYPES,
    SRO_TYPES,
    SSDEEP,
    STIX_TS,
    STRING_LITERAL,
    UUID_ID,
)
from .patterns import analyze_pattern


# --------------------------------------------------------------------------
# Per-object checks (run in worker processes)
# --------------------------------------------------------------------------

def parse_ts(value):
    """Parse a STIX timestamp (UTC, 'Z'). Returns aware datetime or raises."""
    if not isinstance(value, str):
        raise ValueError("timestamp is not a string")
    m = STIX_TS.fullmatch(value)
    if not m:
        raise ValueError(f"not a STIX timestamp (YYYY-MM-DDTHH:MM:SS[.s]Z): {value[:40]}")
    y, mo, d, h, mi, s, frac = m.groups()
    micro = int((frac or "0")[:6].ljust(6, "0"))
    return datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), micro,
                    tzinfo=timezone.utc)


def norm_ts(value):
    """Sortable normalized timestamp string, or '' if absent/invalid."""
    try:
        return parse_ts(value).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (ValueError, TypeError):
        return ""


def valid_ip(value, version):
    if not isinstance(value, str):
        return False
    try:
        result = (ipaddress.ip_network(value, strict=False)
                  if "/" in value else ipaddress.ip_address(value))
        return result.version == version
    except ValueError:
        return False


def validate_hash(algorithm, value, add, stats, path):
    stats["hashes_checked"] += 1
    if not isinstance(value, str):
        add("error", "HASH_TYPE", path, "Hash value must be a string")
        return
    if not isinstance(algorithm, str) or not HASH_KEY.fullmatch(algorithm):
        add("error", "HASH_ALGORITHM_NAME", path, f"Invalid hash algorithm name: {algorithm!r}")
        return
    normalized = re.sub(r"[^A-Za-z0-9]", "", algorithm).upper()
    if normalized in HEX_LENGTHS:
        expected = HEX_LENGTHS[normalized]
        if len(value) != expected or not HEX.fullmatch(value):
            add("error", "HASH_FORMAT", path,
                f"{algorithm} must be {expected} hex characters; "
                f"got length={len(value)}")
    elif normalized == "SSDEEP":
        if not SSDEEP.fullmatch(value) or int(value.split(":", 1)[0]) <= 0:
            add("error", "HASH_SSDEEP", path, "SSDEEP expects blocksize:hash1:hash2")
    elif normalized == "TLSH":
        candidate = value[2:] if value.startswith(("T1", "t1")) else value
        if len(candidate) != 70 or not HEX.fullmatch(candidate):
            add("error", "HASH_TLSH", path, "TLSH expects 70 hex characters (optional T1 prefix)")
    else:
        add("warning", "HASH_UNKNOWN_ALGORITHM", path,
            f"No specific check for {algorithm}; custom algorithm names are allowed in STIX")


def check_nested_hashes(value, add, stats, path=""):
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}" if path else key
            if key == "hashes":
                if not isinstance(child, dict):
                    add("error", "HASHES_NOT_OBJECT", child_path,
                        "hashes must be an object of algorithm:value")
                else:
                    for algo, hval in child.items():
                        validate_hash(algo, hval, add, stats, f"{child_path}.{algo}")
            else:
                check_nested_hashes(child, add, stats, child_path)
    elif isinstance(value, list):
        for pos, child in enumerate(value):
            check_nested_hashes(child, add, stats, f"{path}[{pos}]")


def check_ip(value, version, add, stats, path, defanged=False):
    stats["ip_values_checked"] += 1
    if not valid_ip(value, version):
        add("warning" if defanged else "error", f"IPV{version}_INVALID", path,
            f"Not a valid IPv{version} address or CIDR: {str(value)[:160]}")


def check_pattern_literals(pattern, add, stats):
    """Check literal values in a STIX pattern; return [(path, value)] for later checks."""
    expressions = [(m.group("path"), m.group("literal"))
                   for m in PATTERN_COMPARE.finditer(pattern)
                   if m.group("operator") in ("=", "ISSUBSET")]
    for m in PATTERN_IN.finditer(pattern):
        expressions.extend((m.group("path"), lit.group())
                           for lit in STRING_LITERAL.finditer(m.group("literals")))
    values = []
    for path, literal in expressions:
        try:
            val = ast.literal_eval(literal)
        except (SyntaxError, ValueError):
            continue  # grammar validator reports invalid escapes
        if not isinstance(val, str):
            continue
        values.append((path, val))
        low = path.lower()
        if low == "ipv4-addr:value":
            check_ip(val, 4, add, stats, f"pattern:{path}")
        elif low == "ipv6-addr:value":
            check_ip(val, 6, add, stats, f"pattern:{path}")
        else:
            hit = PATTERN_HASH_KEY.search(path)
            if hit:
                validate_hash(hit.group(1) or hit.group(2), val, add, stats, f"pattern:{path}")
    return values


def check_indicator(obj, add, stats, info_out=None):
    if obj.get("pattern_type") != "stix":
        return []  # Sigma, YARA, Snort etc. have their own languages
    pattern = obj.get("pattern")
    if not isinstance(pattern, str):
        return []  # schema validator reports this
    stats["patterns_checked"] += 1
    try:
        errors, info = analyze_pattern(pattern)
        if info_out is not None:
            info_out["info"] = info
        for error in errors[:10]:
            add("error", "STIX_PATTERN", "pattern", str(error))
        if len(errors) > 10:
            add("warning", "STIX_PATTERN_MORE_ERRORS", "pattern",
                f"{len(errors) - 10} additional parser errors not shown")
    except Exception as exc:  # noqa: BLE001
        add("error", "STIX_PATTERN_EXCEPTION", "pattern", repr(exc))
    return check_pattern_literals(pattern, add, stats)


def check_dates(obj, add):
    for field in ("created", "modified"):
        if field in obj:
            try:
                parse_ts(obj[field])
            except ValueError as exc:
                add("error", "TIMESTAMP_FORMAT", field, str(exc))
    # STIX 2.1 ordering rules, as enforced by the stix2 library and the OASIS
    # validator: strict = MUST be later, otherwise later or equal.
    pairs = [
        ("created", "modified", False),
        ("valid_from", "valid_until", True),     # indicator
        ("first_seen", "last_seen", False),      # sighting, campaign, infrastructure, ...
        ("start_time", "stop_time", True),       # relationship
        ("first_observed", "last_observed", False),  # observed-data
    ]
    if obj.get("type") == "network-traffic":
        pairs.append(("start", "end", False))
        if obj.get("is_active") is True and "end" in obj:
            add("error", "NETWORK_TRAFFIC_ACTIVE_END", "is_active/end",
                "is_active is true, so end must not be present")
    for earlier, later, strict in pairs:
        if earlier not in obj or later not in obj:
            continue
        try:
            a, b = parse_ts(obj[earlier]), parse_ts(obj[later])
        except ValueError as exc:
            if earlier not in ("created",):
                add("error", "TIMESTAMP_FORMAT", f"{earlier}/{later}", str(exc))
            continue
        if a > b or (strict and a == b):
            add("error", "TIMESTAMP_ORDER", f"{earlier}/{later}",
                f"{later} ({obj[later]}) must be {'later than' if strict else 'equal to or later than'} "
                f"{earlier} ({obj[earlier]})")


def check_id(obj, oid, add):
    if not isinstance(oid, str):
        add("error", "ID_MISSING", "id", "STIX ID missing or not a string")
        return
    match = UUID_ID.fullmatch(oid)
    if not match:
        add("error", "ID_FORMAT", "id", "STIX ID must be type--UUID")
        return
    if obj.get("type") != match.group("kind"):
        add("error", "ID_TYPE_MISMATCH", "id",
            f"ID prefix {match.group('kind')} differs from type {obj.get('type')}")
    try:
        uid = uuid.UUID(match.group("uuid"))
        if uid.version not in (4, 5):
            add("error", "UUID_VERSION", "id", f"UUID version {uid.version} is not 4 or 5")
    except ValueError:
        add("error", "ID_UUID", "id", "UUID part is invalid")


def collect_refs(obj):
    """Yield (path, target) for every *_ref / *_refs value that looks like an ID."""
    out = []

    def walk(value, path):
        if isinstance(value, dict):
            for key, child in value.items():
                p = f"{path}.{key}" if path else key
                if key.endswith("_ref") and isinstance(child, str):
                    if LOOKS_LIKE_ID.match(child):
                        out.append((p, child))
                elif key.endswith("_refs") and isinstance(child, list):
                    for item in child:
                        if isinstance(item, str) and LOOKS_LIKE_ID.match(item):
                            out.append((p, item))
                else:
                    walk(child, p)
        elif isinstance(value, list):
            for child in value:
                walk(child, path)

    walk(obj, "")
    # strip list indices from paths, dedupe
    return sorted({(INDEX_SUFFIX.sub("", p), t) for p, t in out})


def object_category(kind, obj):
    if kind in SDO_TYPES:
        return "sdo"
    if kind in SRO_TYPES:
        return "sro"
    if kind in META_TYPES:
        return "meta"
    # custom objects: SDO-like when they carry the common SDO properties
    if isinstance(kind, str) and kind.startswith("x-") and "created" in obj:
        return "sdo"
    return "sco"


def marking_label(obj):
    if isinstance(obj.get("name"), str):
        return obj["name"]
    definition = obj.get("definition")
    if isinstance(definition, dict):
        if "tlp" in definition:
            return f"TLP:{str(definition['tlp']).upper()}"
        if "statement" in definition:
            return f"Statement: {str(definition['statement'])[:60]}"
    return None


def short_hash(text):
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:20]
