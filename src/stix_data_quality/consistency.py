"""Consistency and completeness checks: locations, vocabularies, references, kill chains."""

import collections
import ipaddress
import re
import urllib.parse

from .codes import code_severity
from .constants import (
    ATTACK_SOURCES,
    RESERVED_DOMAINS,
    RESERVED_TLDS,
    TLP2_ID_BY_LEVEL,
    TLP_VERSION_OF_ID,
    WELL_KNOWN_MARKINGS,
    tlp_rank,
)
from .deps import stix_enums
from .urls import BLOCKING, looks_defanged, url_findings


# --------------------------------------------------------------------------
# Consistency and completeness helpers (worker side)
# --------------------------------------------------------------------------

try:  # offline ISO 3166 data; the location ISO checks are skipped without it
    import pycountry
except ImportError:  # pragma: no cover
    pycountry = None

# Names people use that are not in ISO 3166-1 (mapped to the ISO alpha-2 code).
COUNTRY_ALIASES = {
    "holland": "NL", "uk": "GB", "great britain": "GB", "britain": "GB", "usa": "US",
    "u.s.": "US", "u.s.a.": "US", "united states of america": "US", "america": "US",
    "russia": "RU", "czech republic": "CZ", "turkey": "TR", "macedonia": "MK",
    "ivory coast": "CI", "swaziland": "SZ", "burma": "MM", "palestine": "PS",
    "vatican": "VA", "vatican city": "VA", "brunei": "BN", "cape verde": "CV",
    "south korea": "KR", "north korea": "KP", "iran": "IR", "syria": "SY",
    "vietnam": "VN", "laos": "LA", "moldova": "MD", "bolivia": "BO", "venezuela": "VE",
    "tanzania": "TZ", "taiwan": "TW", "uae": "AE", "kosovo": "XK",
}
# Frequent non-ISO country codes and what they should be.
COUNTRY_CODE_FIXES = {"UK": "GB", "EL": "GR", "EN": "GB"}
# XK (Kosovo) is a user-assigned code, widely used in CTI; accepted.
USER_ASSIGNED_COUNTRIES = {"XK": "Kosovo"}

# Kill chains. ATT&CK tactic short names: Enterprise ATT&CK v20.1 (15 tactics) plus
# names used by earlier versions, so older data is not flagged.
ATTACK_TACTICS = {
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "stealth", "defense-impairment", "defense-evasion",
    "credential-access", "discovery", "lateral-movement", "collection",
    "command-and-control", "exfiltration", "impact",
}
LOCKHEED_PHASES = {"reconnaissance", "weaponization", "delivery", "exploitation",
                   "installation", "command-and-control", "actions-on-objectives"}
KILL_CHAIN_NAMES = {"mitre-attack": ATTACK_TACTICS,
                    "lockheed-martin-cyber-kill-chain": LOCKHEED_PHASES}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
ATTACK_ID_RE = re.compile(r"^(T\d{4}(\.\d{3})?|TA\d{4}|S\d{4}|G\d{4}|M\d{4}|C\d{4}|DS\d{4}"
                          r"|DET\d{4}|AN\d{4}|A\d{4})$")
DOMAIN_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+$")

# Fields that make an object useful for analysts, per type. Properties the
# spec already requires, and checks that exist elsewhere (indicator types,
# vulnerability references, ATT&CK IDs), are left out.
COMPLETENESS_FIELDS = {
    "threat-actor": ["threat_actor_types", "aliases", "description"],
    "intrusion-set": ["aliases", "description"],
    "malware": ["malware_types", "description"],
    "tool": ["tool_types", "description"],
    "campaign": ["description", "first_seen"],
    "attack-pattern": ["description", "kill_chain_phases"],
    "vulnerability": ["description"],
    "identity": ["identity_class"],
    "infrastructure": ["infrastructure_types", "description"],
    "report": ["description"],
    "course-of-action": ["description"],
    "incident": ["description"],
}


def build_vocabularies():
    """{type: {property: set(vocabulary)}} from the OASIS validator's tables."""
    vocab = {}
    skip = {"HASH_ALGO", "MARKING_DEFINITION", "WINDOWS_PEBINARY_TYPE", "ACCOUNT_TYPE"}
    for name in dir(stix_enums):
        if not name.endswith("_USES") or name[:-5] in skip:
            continue
        values = getattr(stix_enums, name[:-5] + "_OV", None)
        uses = getattr(stix_enums, name)
        if not values or not isinstance(uses, dict):
            continue
        for otype, props in uses.items():
            for prop in props:
                vocab.setdefault(otype, {}).setdefault(prop, set()).update(values)
    return vocab


def fold(text):
    """Case-, accent- and punctuation-insensitive form of a name."""
    import unicodedata
    text = unicodedata.normalize("NFKD", str(text)).encode("ascii", "ignore").decode()
    text = text.casefold().replace("&", " and ")
    text = re.sub(r"^the\s+", "", text.strip())
    return re.sub(r"[^a-z0-9]+", " ", text).strip()


def vocab_form(text):
    return re.sub(r"[\s_]+", "-", str(text).strip().lower())


class IsoData:
    """ISO 3166-1/2 lookups built once per process from pycountry."""

    def __init__(self):
        self.available = pycountry is not None
        self.alpha2, self.alpha3, self.names, self.subdivisions = set(), {}, {}, set()
        self.display = {}
        if not self.available:
            return
        for c in pycountry.countries:
            self.alpha2.add(c.alpha_2)
            self.alpha3[c.alpha_3] = c.alpha_2
            self.display[c.alpha_2] = getattr(c, "common_name", None) or c.name
            for attr in ("name", "common_name", "official_name"):
                value = getattr(c, attr, None)
                if value:
                    self.names.setdefault(fold(value), c.alpha_2)
                    if ", " in value:  # "Korea, Republic of" -> "Republic of Korea"
                        head, tail = value.split(", ", 1)
                        self.names.setdefault(fold(f"{tail} {head}"), c.alpha_2)
        for alias, code in COUNTRY_ALIASES.items():
            self.names.setdefault(fold(alias), code)
        self.display.update(USER_ASSIGNED_COUNTRIES)
        self.subdivisions = {s.code.upper() for s in pycountry.subdivisions}

    def code_for_name(self, name):
        return self.names.get(fold(name)) if name else None


def region_key(text):
    return " ".join(w for w in fold(str(text).replace("-", " ")).split() if w not in ("and", "the"))


REGION_NAMES = {region_key(r): r for r in getattr(stix_enums, "REGION_OV", [])}


def location_checks(obj, add, defer, iso, skip_schema):
    """Returns (location key, display name) for duplicate/variant grouping."""
    lat, lon = obj.get("latitude"), obj.get("longitude")
    if skip_schema:  # the OASIS schema enforces these MUST rules otherwise
        if (lat is None) != (lon is None) or (obj.get("precision") is not None
                                              and (lat is None or lon is None)):
            add("error", "LOCATION_COORDINATES_INVALID", "latitude/longitude",
                "latitude and longitude must both be present (also when precision is set)")
        for value, lo, hi, field in ((lat, -90, 90, "latitude"), (lon, -180, 180, "longitude")):
            if isinstance(value, (int, float)) and not lo <= value <= hi:
                add("error", "LOCATION_COORDINATES_INVALID", field,
                    f"{field} {value} outside {lo}..{hi}")
        if not obj.get("region") and not obj.get("country") and (lat is None or lon is None):
            add("error", "LOCATION_EMPTY", "region/country/latitude",
                "At least one of region, country or latitude+longitude must be present")
    # region or country stored as city/name (OpenCTI exports regions such as "Asia" this way)
    if not obj.get("region"):
        empty = not obj.get("country") and (lat is None or lon is None)
        for field in ("city", "name"):
            value = obj.get(field)
            if not isinstance(value, str) or not value.strip() or (field == "name" and not empty):
                continue
            region = REGION_NAMES.get(region_key(value))
            if region:
                defer("LOCATION_WRONG_FIELD", field,
                      f"'{value}' in {field} is a region; use \"region\": \"{region}\""
                      + (" (without it the location is invalid STIX)" if empty else ""))
                break
            code_ = iso.code_for_name(value) if (iso.available and field == "city") else None
            if code_ and not obj.get("country"):
                defer("LOCATION_WRONG_FIELD", field,
                      f"'{value}' in city is a country; use \"country\": \"{code_}\"")
                break
    if not iso.available:
        return None, None

    name = obj.get("name") if isinstance(obj.get("name"), str) else None
    country = obj.get("country") if isinstance(obj.get("country"), str) else None
    code = None
    if country:
        raw = country.strip()
        up = raw.upper()
        if up in iso.alpha2 or up in USER_ASSIGNED_COUNTRIES:
            code = up
        else:
            hint = (COUNTRY_CODE_FIXES.get(up) or iso.alpha3.get(up)
                    or iso.code_for_name(raw))
            defer("LOCATION_COUNTRY_INVALID", "country",
                  f"'{raw}' is not an ISO 3166-1 alpha-2 code"
                  + (f"; use '{hint}' ({iso.display.get(hint, hint)})" if hint else ""))
            code = hint
    ltype = str(obj.get("x_opencti_location_type") or "").lower()
    name_code = iso.code_for_name(name) if name else None
    if code and name_code and name_code != code and ltype in ("", "country"):
        defer("LOCATION_NAME_COUNTRY_MISMATCH", "name/country",
              f"name '{name}' is {iso.display.get(name_code, name_code)} ({name_code}), "
              f"but country is {country}")
    area = obj.get("administrative_area")
    if isinstance(area, str) and area.strip():
        a = area.strip().upper()
        if a not in iso.subdivisions:
            defer("LOCATION_ADMIN_AREA_INVALID", "administrative_area",
                  f"'{area}' is not an ISO 3166-2 code")
        elif code and not a.startswith(code + "-"):
            defer("LOCATION_ADMIN_AREA_INVALID", "administrative_area",
                  f"'{area}' does not belong to country {code}")
    code = code or name_code
    has_detail = any(obj.get(k) for k in ("city", "administrative_area", "street_address",
                                          "postal_code")) or lat is not None
    if ltype == "city" or obj.get("city"):
        city = obj.get("city") or name
        if isinstance(city, str) and city.strip():
            return f"city:{code or '?'}:{fold(city)}", city.strip()
        return None, None
    if code and (ltype == "country" or (not has_detail and not obj.get("region"))):
        return f"country:{code}", (name or country or code).strip()
    return None, None


def vocab_checks(obj, defer, vocab):
    for prop, values in vocab.get(obj.get("type"), {}).items():
        raw = obj.get(prop)
        for item in (raw if isinstance(raw, list) else [raw]):
            if isinstance(item, str) and item not in values and vocab_form(item) in values:
                defer("VOCAB_VARIANT", prop,
                      f"'{item}' is a variant of the vocabulary value '{vocab_form(item)}'")


def external_reference_checks(obj, add_defer):
    refs = obj.get("external_references")
    sources, seen = [], set()
    if not isinstance(refs, list):
        return sources
    for i, ref in enumerate(refs):
        if not isinstance(ref, dict):
            continue
        src = ref.get("source_name")
        ext_id = ref.get("external_id")
        url = ref.get("url")
        if isinstance(src, str) and src.strip():
            sources.append(src.strip())
        where = f"external_references[{i}]"
        if isinstance(ext_id, str):
            if (ext_id.upper().startswith("CVE") or str(src).lower() == "cve") \
                    and not CVE_RE.fullmatch(ext_id):
                add_defer("EXTREF_CVE_INVALID", where, f"'{ext_id}' is not CVE-YYYY-NNNN(+)")
            if src in ATTACK_SOURCES and not ATTACK_ID_RE.fullmatch(ext_id):
                add_defer("EXTREF_ATTACK_ID_INVALID", where,
                          f"'{ext_id}' is not a valid ATT&CK ID (e.g. T1059.001, TA0001)")
        found = url_findings(url) if isinstance(url, str) else []
        for code, msg in found:
            add_defer(code, f"{where}.url", msg)
        if isinstance(url, str) and not BLOCKING & {c for c, _ in found}:
            try:
                parts = urllib.parse.urlsplit(url.strip())
                ok = parts.scheme in ("http", "https", "ftp") and bool(parts.netloc)
            except ValueError:
                ok = False
            if not ok:
                add_defer("EXTREF_URL_INVALID", where, f"'{url[:120]}' is not a valid URL")
        key = (fold(src or ""), str(ext_id or "").strip().lower(), str(url or "").strip().lower())
        if key in seen and key != ("", "", ""):
            add_defer("EXTREF_DUPLICATE", where, f"duplicate of an earlier reference ({src})")
        seen.add(key)
    return sources


def kill_chain_variant(name):
    """The well-known kill chain name that `name` is a spelling variant of, or None."""
    if not isinstance(name, str) or name in KILL_CHAIN_NAMES:
        return None
    squeezed = fold(name.lower().replace("att&ck", "attack")).replace(" ", "")
    for known in KILL_CHAIN_NAMES:
        if squeezed == fold(known).replace(" ", "") or (
                known == "lockheed-martin-cyber-kill-chain" and "lockheed" in squeezed):
            return known
    return None


def kill_chain_checks(obj, defer, skip_schema):
    phases = obj.get("kill_chain_phases")
    if not isinstance(phases, list):
        return
    for i, ph in enumerate(phases):
        if not isinstance(ph, dict):
            continue
        name, phase = ph.get("kill_chain_name"), ph.get("phase_name")
        if not isinstance(name, str) or not isinstance(phase, str):
            continue
        where = f"kill_chain_phases[{i}]"
        canonical = vocab_form(name)
        known = kill_chain_variant(name)
        if known:
            defer("KILL_CHAIN_NAME_VARIANT", where, f"kill_chain_name '{name}' should be '{known}'")
            canonical = known
        valid = KILL_CHAIN_NAMES.get(canonical)
        if valid and vocab_form(phase) not in valid:
            defer("KILL_CHAIN_PHASE_UNKNOWN", where,
                  f"'{phase}' is not a phase of {canonical}")
        elif skip_schema and (phase != phase.lower() or " " in phase or "_" in phase):
            # the OASIS validator reports this as best practice when schema validation runs
            defer("KILL_CHAIN_FORMAT", where,
                  f"phase_name '{phase}' should be lower case with hyphens")


def domain_problem(host, tlds):
    host = host.strip().rstrip(".").lower()
    if not host or len(host) > 253:
        return "invalid length"
    try:
        ipaddress.ip_address(host)
        return "is an IP address, not a domain name"
    except ValueError:
        pass
    labels = host.split(".")
    reserved = labels[-1] in RESERVED_TLDS or host in RESERVED_DOMAINS
    if len(labels) < 2 and not reserved:  # 'localhost' is reserved, not a missing TLD
        return "has no top-level domain"
    for label in labels:
        try:
            label.encode("ascii")
        except UnicodeEncodeError:
            try:
                label = label.encode("idna").decode()
            except UnicodeError:
                return f"label '{label[:40]}' is not valid"
        if not DOMAIN_LABEL_RE.fullmatch(label):
            return f"label '{label[:40]}' is not valid"
    if reserved:
        return None  # reported as FP_RESERVED_DOMAIN for indicators
    if tlds and labels[-1] not in tlds:
        try:
            ace = labels[-1].encode("idna").decode()
        except UnicodeError:
            ace = labels[-1]
        if ace not in tlds:
            return f"unknown top-level domain '.{labels[-1]}'"
    return None


def value_checks(kind, value, where, defer, tlds, defanged=False):
    """Syntax of observable values (SCO value or indicator literal).

    defanged: the SCO has defanged: true, so a defanged URL is expected there.
    """
    if not isinstance(value, str):
        return
    v = value.strip()
    if kind == "url":
        found = url_findings(value, defanged_ok=defanged)
        for code, msg in found:
            defer(code, where, msg)
        if BLOCKING & {c for c, _ in found} or (defanged and looks_defanged(value)):
            return
    if kind == "domain-name":
        problem = domain_problem(v, tlds)
        if problem:
            code = "OBSERVABLE_TLD_UNKNOWN" if problem.startswith("unknown top") \
                else "OBSERVABLE_DOMAIN_INVALID"
            defer(code, where, f"'{v[:120]}' {problem}")
    elif kind == "email-addr":
        if not EMAIL_RE.fullmatch(v):
            defer("OBSERVABLE_EMAIL_INVALID", where, f"'{v[:120]}' is not an e-mail address")
        else:
            problem = domain_problem(v.rsplit("@", 1)[1], tlds)
            if problem and not problem.startswith("is an IP"):
                code = "OBSERVABLE_TLD_UNKNOWN" if problem.startswith("unknown top") \
                    else "OBSERVABLE_EMAIL_INVALID"
                defer(code, where, f"'{v[:120]}': domain {problem}")
    elif kind == "url":
        try:
            parts = urllib.parse.urlsplit(v)
            host = parts.hostname
        except ValueError:
            parts, host = None, None
        if not parts or not parts.scheme or not host:
            defer("OBSERVABLE_URL_INVALID", where, f"'{v[:120]}' has no scheme or host")
        else:
            problem = domain_problem(host, tlds)
            if problem and not problem.startswith("is an IP"):
                code = "OBSERVABLE_TLD_UNKNOWN" if problem.startswith("unknown top") \
                    else "OBSERVABLE_URL_INVALID"
                defer(code, where, f"'{v[:120]}': host {problem}")


def completeness_missing(obj):
    fields = COMPLETENESS_FIELDS.get(obj.get("type"))
    if not fields:
        return None
    missing = [f for f in fields if not obj.get(f) or
               (isinstance(obj.get(f), str) and not obj[f].strip())]
    if obj.get("type") == "identity" and obj.get("identity_class") == "organization" \
            and not obj.get("sectors"):
        missing.append("sectors")
    return missing


def source_key(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower().replace("att&ck", "attack"))


def consistency_checks(st, args, log):
    """Dataset-wide consistency: indicator vs observable, duplicate locations,
    spelling variants of locations and reference sources."""
    db = st.db

    def insert(rows):
        st.add_issues([(code_severity(r[0]),) + tuple(r) for r in rows])

    log("Consistency checks...")
    db.executescript("""
        CREATE TABLE based_on AS
            SELECT r.id AS rel, s.target AS ind, t.target AS obs FROM latest r
            JOIN lrefs s ON s.src_id = r.id AND s.path = 'source_ref'
            JOIN lrefs t ON t.src_id = r.id AND t.path = 'target_ref'
            WHERE r.type = 'relationship' AND r.rel_type = 'based-on' AND r.revoked = 0
              AND s.target LIKE 'indicator--%';
        CREATE INDEX based_on_ind ON based_on (ind);
    """)
    # same observable type, different normalised value
    rows = []
    for ind, f, p, i_txt, obs, o_txt, rel in st.q("""
            SELECT i.id, i.file, i.pos, i.cmp_text, o.id, o.cmp_text, b.rel
            FROM based_on b
            JOIN latest i ON i.id = b.ind AND i.revoked = 0 AND i.cmp_text IS NOT NULL
            JOIN latest o ON o.id = b.obs AND o.revoked = 0 AND o.cmp_text IS NOT NULL
            WHERE substr(i.cmp_text, 1, instr(i.cmp_text, ':') - 1) = o.type
              AND i.cmp_text <> o.cmp_text"""):
        rows.append(("INDICATOR_OBSERVABLE_MISMATCH", ind, "indicator", f, p, "pattern",
                     f"Pattern '{i_txt.split(' = ', 1)[-1]}' differs from the observable it is "
                     f"based on: '{o_txt.split(' = ', 1)[-1]}' ({obs})"))
    # hashes: shared algorithm(s) but no matching value
    for ind, f, p, obs in st.q("""
            SELECT DISTINCT i.id, i.file, i.pos, b.obs FROM based_on b
            JOIN latest i ON i.id = b.ind AND i.revoked = 0
            WHERE EXISTS (SELECT 1 FROM lhash x JOIN lhash y ON y.alg = x.alg
                          WHERE x.id = b.ind AND y.id = b.obs)
              AND NOT EXISTS (SELECT 1 FROM lhash x JOIN lhash y
                              ON y.alg = x.alg AND y.val = x.val
                              WHERE x.id = b.ind AND y.id = b.obs)"""):
        rows.append(("INDICATOR_OBSERVABLE_MISMATCH", ind, "indicator", f, p, "pattern",
                     f"Hash(es) in the pattern differ from the file it is based on ({obs})"))
    insert(rows)

    # locations: same country/city under several IDs, and spelling variants
    db.executescript("""
        CREATE TABLE loc AS SELECT id, file, pos, loc_key, loc_name FROM latest
            WHERE type = 'location' AND revoked = 0 AND loc_key IS NOT NULL;
        CREATE INDEX loc_key ON loc (loc_key);
    """)
    insert(("LOCATION_DUPLICATE", i, "location", f, p, "name/country",
            f"Same {key.split(':')[0]} as {n - 1} other location object(s): "
            f"{key.split(':', 1)[1].replace(':', ' / ')} ({name})")
           for i, f, p, key, name, n in st.q("""
               SELECT l.id, l.file, l.pos, l.loc_key, l.loc_name, g.n FROM loc l
               JOIN (SELECT loc_key, COUNT(DISTINCT id) AS n FROM loc GROUP BY loc_key
                     HAVING COUNT(DISTINCT id) > 1) g ON g.loc_key = l.loc_key"""))
    insert(("LOCATION_NAME_VARIANTS", None, "location", None, 0, "name",
            f"{key.split(':')[0].title()} {key.split(':', 1)[1].replace(':', ' / ')} is written "
            f"as: " + names)
           for key, names in st.q("""
               SELECT loc_key, GROUP_CONCAT('"' || loc_name || '" (' || n || ')', ', ') FROM (
                   SELECT loc_key, loc_name, COUNT(*) AS n FROM loc
                   GROUP BY loc_key, loc_name ORDER BY loc_key, n DESC)
               GROUP BY loc_key HAVING COUNT(*) > 1"""))

    groups = collections.defaultdict(list)
    for src, n in st.q("""SELECT e.source, COUNT(DISTINCT e.id) FROM extsrc e
                          JOIN latest l ON l.id = e.id AND l.version = e.version
                          WHERE l.revoked = 0 GROUP BY e.source"""):
        groups[source_key(src)].append((n, src))
    # TLP 1.0 and 2.0 in one dataset
    db.execute("CREATE TABLE mdef_version (id TEXT PRIMARY KEY, version TEXT)")
    db.executemany("INSERT OR IGNORE INTO mdef_version VALUES (?, ?)", TLP_VERSION_OF_ID.items())
    db.executescript("""
        INSERT OR REPLACE INTO mdef_version
            SELECT id, tlp_version FROM latest
            WHERE type = 'marking-definition' AND tlp_version IS NOT NULL;
        CREATE TABLE obj_tlp_ver AS
            SELECT r.src_id AS id, MIN(r.src_type) AS type, MIN(r.file) AS file, MIN(r.pos) AS pos,
                   MAX(v.version = '1.0') AS has10, MAX(v.version = '2.0') AS has20,
                   GROUP_CONCAT(CASE WHEN v.version = '1.0' THEN r.target END) AS targets10
            FROM lrefs r JOIN mdef_version v ON v.id = r.target
            WHERE r.path = 'object_marking_refs' AND r.src_revoked = 0
            GROUP BY r.src_id;
    """)
    n10 = st.one("SELECT COUNT(*) FROM obj_tlp_ver WHERE has10")
    n20 = st.one("SELECT COUNT(*) FROM obj_tlp_ver WHERE has20")
    if n10 and n20:
        label_of = dict(st.q("SELECT id, name FROM latest WHERE type = 'marking-definition'"))
        label_of.update(WELL_KNOWN_MARKINGS)
        rows = []
        for oid, otype, f, p, targets in st.q(
                "SELECT id, type, file, pos, targets10 FROM obj_tlp_ver WHERE has10"):
            advice = []
            for target in sorted(set((targets or "").split(","))):
                label = str(label_of.get(target) or target)
                level = (tlp_rank(label) is not None and
                         label.upper().split(":", 1)[1].strip().replace("WHITE", "CLEAR"))
                if level in TLP2_ID_BY_LEVEL:
                    hint = ("TLP:AMBER or TLP:AMBER+STRICT" if level == "AMBER"
                            else f"TLP:{level} ({TLP2_ID_BY_LEVEL[level]})")
                    advice.append(f"{label} (1.0) -> {hint}")
                else:
                    advice.append(f"{label} (1.0)")
            rows.append(("MARKING_TLP_VERSION_MIX", oid, otype, f, p, "object_marking_refs",
                         f"TLP 1.0 marking while {n20:,} objects use TLP 2.0: " + "; ".join(advice)))
        insert(rows)

    insert(("EXTREF_SOURCE_VARIANTS", None, None, None, 0, "external_references.source_name",
            "source_name written as: " + ", ".join(f'"{s}" ({n:,})'
                                                    for n, s in sorted(v, reverse=True)))
           for k, v in groups.items() if k and len(v) > 1)
