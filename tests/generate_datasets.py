#!/usr/bin/env python3
"""Generate synthetic STIX 2.1 test datasets.

  basic   small bundle with structural and core quality defects
  checks  bundle with exactly one trigger per urgent/recommendation check
  compare two bundles A and B for `stix-dq compare`, one case per match outcome
  large   N mostly-valid objects for performance testing (gzip)

All dates are relative to "now", so the expected results stay stable over time.

Usage:
  python3 tests/generate_datasets.py basic  out/basic.json
  python3 tests/generate_datasets.py checks out/checks.json out/warninglist.txt
  python3 tests/generate_datasets.py compare out/a.json out/b.json
  python3 tests/generate_datasets.py large  out/large.json.gz 200000
"""
from datetime import datetime, timedelta, timezone
import gzip
import json
import random
import sys
import uuid

TLP1_GREEN = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
TLP2_RED = "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1"
PAP_AMBER = "marking-definition--60f8932b-e51e-4458-b265-a2e8be9a80ab"
NOW = datetime.now(timezone.utc)


def ts(days):
    """Timestamp `days` from now (negative = past)."""
    return (NOW + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def sid(kind):
    return f"{kind}--{uuid.uuid4()}"


def author():
    return {"type": "identity", "spec_version": "2.1", "id": sid("identity"),
            "created": ts(-60), "modified": ts(-60), "name": "LH Networks B.V.",
            "identity_class": "organization", "sectors": ["technology"],
            "contact_information": "https://lhnetworks.nl"}


# --------------------------------------------------------------------------
def basic():
    ident = author()
    created = ts(-30)

    def base(kind, **kw):
        return {"type": kind, "spec_version": "2.1", "id": sid(kind), "created": created,
                "modified": created, "created_by_ref": ident["id"],
                "object_marking_refs": [TLP1_GREEN], **kw}

    own_marking = {"type": "marking-definition", "spec_version": "2.1",
                   "id": sid("marking-definition"), "created": created, "name": "PAP:AMBER",
                   "definition_type": "statement", "definition": {"statement": "PAP:AMBER"}}
    mal = base("malware", name="Emotet", is_family=True)
    good = base("indicator", name="good", pattern="[ipv4-addr:value = '1.2.3.4']",
                pattern_type="stix", valid_from=created, labels=["c2"], description="C2")
    contextless = base("indicator", name="nocontext", pattern_type="stix", valid_from=created,
                       pattern="[domain-name:value = 'x.example']")
    rel_only = base("indicator", name="relonly", pattern_type="stix", valid_from=created,
                    pattern="[url:value = 'http://a.example/']")
    bad_hash = base("indicator", name="badhash", description="d", pattern_type="stix",
                    pattern="[file:hashes.'SHA-256' = 'abc']", valid_from=created)
    expired = base("indicator", name="expired", labels=["x"], pattern_type="stix",
                   pattern="[ipv4-addr:value = '5.6.7.8']",
                   valid_from="2020-01-01T00:00:00Z", valid_until="2021-01-01T00:00:00Z")
    no_mark = base("threat-actor", name="NoMark", threat_actor_types=["crime-syndicate"])
    del no_mark["object_marking_refs"]
    no_author = base("tool", name="NoAuthor")
    del no_author["created_by_ref"]
    unres_author = base("campaign", name="UnresAuthor", created_by_ref=sid("identity"))
    unres_mark = base("attack-pattern", name="UnresMark",
                      object_marking_refs=[sid("marking-definition")])
    own_marked = base("attack-pattern", name="OwnMarking", object_marking_refs=[own_marking["id"]])
    rel1 = base("relationship", relationship_type="indicates", source_ref=good["id"],
                target_ref=mal["id"])
    rel2 = base("relationship", relationship_type="indicates", source_ref=rel_only["id"],
                target_ref=mal["id"])
    dangling = base("relationship", relationship_type="uses", source_ref=mal["id"],
                    target_ref=sid("attack-pattern"))
    ip_bad = {"type": "ipv4-addr", "spec_version": "2.1", "id": sid("ipv4-addr"),
              "value": "999.1.1.1", "object_marking_refs": [TLP1_GREEN]}
    ip_no_mark = {"type": "ipv4-addr", "spec_version": "2.1", "id": sid("ipv4-addr"),
                  "value": "8.8.8.8"}
    mal_v2 = dict(mal, modified=ts(-1), description="updated")      # newer version
    mal_old = dict(mal, modified=ts(-40))                           # older, invalid order
    del mal_old["object_marking_refs"]
    conflict = dict(no_mark, name="NoMark changed")                 # same id+modified
    duplicate = dict(good)                                          # exact duplicate
    report = base("report", name="Rep", published=created, report_types=["threat-report"],
                  object_refs=[contextless["id"], mal["id"]])
    return [ident, own_marking, mal, mal_old, mal_v2, good, contextless, rel_only, bad_hash,
            expired, no_mark, conflict, no_author, unres_author, unres_mark, own_marked,
            rel1, rel2, dangling, ip_bad, ip_no_mark, duplicate, report]


# --------------------------------------------------------------------------
def checks():
    ident = author()
    ident["object_marking_refs"] = [TLP1_GREEN]
    ext = [{"source_name": "lh-networks", "url": "https://lhnetworks.nl/",
            "hashes": {"SHA-256": "a" * 64}}]

    def obj(kind, marks=(TLP1_GREEN,), **kw):
        d = {"type": kind, "spec_version": "2.1", "id": sid(kind),
             "created": kw.pop("created", ts(-30)), "modified": kw.pop("modified", ts(-30)),
             "created_by_ref": ident["id"], "object_marking_refs": list(marks)}
        d.update(kw)
        return {k: v for k, v in d.items() if v is not None}

    def ind(pattern, marks=(TLP1_GREEN,), description=None, **kw):
        base = dict(name="indicator", description=description or f"Observed: {pattern}",
                    labels=["malicious-activity"], pattern=pattern, pattern_type="stix",
                    valid_from=ts(-400), valid_until=ts(365),
                    indicator_types=["malicious-activity"],
                    kill_chain_phases=[{"kill_chain_name": "lockheed-martin-cyber-kill-chain",
                                        "phase_name": "delivery"}],
                    confidence=80, external_references=ext)
        base.update(kw)
        return obj("indicator", marks, **base)

    mal = obj("malware", (TLP2_RED,), name="Emotet", is_family=True,
              description="Banking trojan family")
    mal2 = obj("malware", name="Heodo", aliases=["emotet"], is_family=True,
               description="Same family under another name")
    tool = obj("tool", name="Mimikatz", description="Credential dumping tool")
    revoked = obj("tool", name="Old tool", revoked=True, description="Revoked tool object")
    leaky = ind("[ipv4-addr:value = '45.1.1.20']")
    objs = [
        ident, mal, mal2, tool, revoked, leaky,
        ind("[ipv4-addr:value = '10.1.2.3']"),                            # FP_NON_PUBLIC_IP
        ind("[ipv4-addr:value = '8.0.0.0/8']"),                           # FP_BROAD_CIDR
        ind("[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']"),  # FP_EMPTY_FILE_HASH
        ind("[domain-name:value = 'evil.test']"),                         # FP_RESERVED_DOMAIN
        ind("[url:value = 'https://mail.google.com/x']"),                 # FP_WARNINGLIST
        ind("[ipv4-addr:value = '8.8.8.8']"),                             # FP_WARNINGLIST
        ind("[ipv4-addr:value = '45.1.1.1']", marks=(TLP1_GREEN, TLP2_RED)),  # MARKING_MULTIPLE_TLP
        ind("[ipv4-addr:value = '45.1.1.2']", marks=(PAP_AMBER,)),        # MARKING_NO_TLP
        ind("[ipv4-addr:value = '45.1.1.3']", valid_until=ts(-100)),      # INDICATOR_EXPIRED
        ind("[ipv4-addr:value = '45.1.1.4']", created=ts(-1000), modified=ts(-1000),
            valid_from=ts(-1000), valid_until=None),                      # INDICATOR_STALE
        ind("[ipv4-addr:value = '45.1.1.5']", confidence=None),           # CONFIDENCE_MISSING
        ind("[ipv4-addr:value = '45.1.1.6']"),
        ind("[ipv4-addr:value = '45.1.1.6']"),                            # INDICATOR_DUPLICATE x2
        ind("[ipv4-addr:value = '45.1.1.7']", labels=["C2"]),
        ind("[ipv4-addr:value = '45.1.1.8']", labels=["c2"]),             # LABEL_VARIANTS
        ind("[ipv4-addr:value = '45.1.1.9']", description="short"),       # DESCRIPTION_TOO_SHORT
        ind("[ipv4-addr:value = '45.1.1.10']", external_references=None),  # EXTERNAL_REFERENCES_MISSING
        ind("[ipv4-addr:value = '45.1.1.11']", indicator_types=None),     # INDICATOR_NO_TYPES
        ind("[ipv4-addr:value = '45.1.1.12']", kill_chain_phases=None),   # INDICATOR_NO_KILL_CHAIN
        ind("[ipv4-addr:value = '45.1.1.13']", created=ts(1500), modified=ts(1500),
            valid_from=ts(1500), valid_until=ts(1900)),                   # TIMESTAMP_FUTURE x2
        obj("attack-pattern", name="Phishing", description="Phishing without ATT&CK ID"),  # ATTACK_ID_MISSING
        obj("relationship", relationship_type="indicates", source_ref=leaky["id"],
            target_ref=mal["id"], confidence=50),                         # MARKING_RELATIONSHIP_LEAK
        obj("relationship", (TLP2_RED,), relationship_type="eats", source_ref=mal["id"],
            target_ref=tool["id"], confidence=50),                        # RELATIONSHIP_TYPE_UNEXPECTED
        obj("relationship", (TLP2_RED,), relationship_type="variant-of", source_ref=mal["id"],
            target_ref=mal["id"], confidence=50),                         # RELATIONSHIP_SELF
        obj("relationship", (TLP2_RED,), relationship_type="uses", source_ref=mal["id"],
            target_ref=revoked["id"], confidence=50),                     # RELATIONSHIP_TO_REVOKED
        obj("report", (TLP2_RED,), name="Red report", published=ts(-30),
            report_types=["threat-report"], object_refs=[leaky["id"], mal["id"]],
            external_references=ext, description="Report on Emotet activity"),  # MARKING_CONTAINER_MISMATCH
        obj("grouping", name="Empty", context="suspicious-activity",
            description="Grouping without content"),                      # REPORT_EMPTY (+ schema error)
        obj("report", name="Observables only", published=ts(-30), report_types=["threat-report"],
            object_refs=[sid("ipv4-addr")], external_references=ext,
            description="Only observables in this report"),               # REPORT_OBSERVABLES_ONLY
    ]
    return objs


EXPECTED_CHECKS = {
    "FP_NON_PUBLIC_IP": 1, "FP_BROAD_CIDR": 1, "FP_EMPTY_FILE_HASH": 1,
    "FP_RESERVED_DOMAIN": 1, "FP_WARNINGLIST": 2, "MARKING_MULTIPLE_TLP": 1,
    "MARKING_NO_TLP": 1, "MARKING_RELATIONSHIP_LEAK": 1, "MARKING_CONTAINER_MISMATCH": 1,
    "INDICATOR_EXPIRED": 1, "INDICATOR_STALE": 1, "RELATIONSHIP_TYPE_UNEXPECTED": 1,
    "RELATIONSHIP_SELF": 1, "RELATIONSHIP_TO_REVOKED": 1,
    "CONFIDENCE_MISSING": 1, "INDICATOR_DUPLICATE": 2, "DUPLICATE_ENTITY_NAME": 2,
    "LABEL_VARIANTS": 1, "DESCRIPTION_TOO_SHORT": 1, "EXTERNAL_REFERENCES_MISSING": 1,
    "INDICATOR_NO_TYPES": 1, "INDICATOR_NO_KILL_CHAIN": 1, "TIMESTAMP_FUTURE": 2,
    "ATTACK_ID_MISSING": 1, "REPORT_EMPTY": 1, "REPORT_OBSERVABLES_ONLY": 1,
}


# --------------------------------------------------------------------------
def context_cases():
    """Indicators covering every context level. Returns (objects, {indicator name: level})."""
    ident = author()

    def obj(kind, **kw):
        d = {"type": kind, "spec_version": "2.1", "id": sid(kind), "created": ts(-20),
             "modified": ts(-20), "created_by_ref": ident["id"],
             "object_marking_refs": [TLP1_GREEN]}
        d.update(kw)
        return d

    def sco(value):
        return {"type": "ipv4-addr", "spec_version": "2.1", "id": sid("ipv4-addr"),
                "value": value, "object_marking_refs": [TLP1_GREEN]}

    def ind(name, value, **kw):
        return obj("indicator", name=name, pattern=f"[ipv4-addr:value = '{value}']",
                   pattern_type="stix", valid_from=ts(-20), **kw)

    def rel(rtype, src, tgt, **kw):
        return obj("relationship", relationship_type=rtype, source_ref=src["id"],
                   target_ref=tgt["id"], **kw)

    mal = obj("malware", name="Emotet", is_family=True)
    dead = obj("malware", name="Retired", is_family=True, revoked=True)
    loc = obj("location", country="NL")
    objs, expected = [ident, mal, dead, loc], {}

    def case(level, indicator, *extra):
        objs.append(indicator)
        objs.extend(extra)
        expected[indicator["name"]] = level

    # direct relationship to a threat object
    i = ind("direct", "45.3.0.1")
    case("direct", i, rel("indicates", i, mal))
    # the user's case: based-on observable, observable related to malware -> via observable
    i, o = ind("via-observable", "45.3.0.2"), sco("45.3.0.2")
    case("via_observable", i, o, rel("based-on", i, o), rel("related-to", o, mal))
    # based-on observable, both without anything else -> contextless
    i, o = ind("observable-only", "45.3.0.3"), sco("45.3.0.3")
    case("none", i, o, rel("based-on", i, o))
    # same, but with a generic label -> thin
    i, o = ind("observable-plus-label", "45.3.0.4", labels=["malicious"]), sco("45.3.0.4")
    case("thin", i, o, rel("based-on", i, o))
    # description that only repeats the value -> does not count -> contextless
    i, o = ind("description-is-value", "45.3.0.5", description="45.3.0.5"), sco("45.3.0.5")
    case("none", i, o, rel("based-on", i, o))
    # meaningful description, but only related to a location -> thin
    i = ind("location-only", "45.3.0.6",
            description="Scanning host observed against Dutch government networks")
    case("thin", i, rel("related-to", i, loc))
    # sighting only
    i = ind("sighted", "45.3.0.7")
    case("sighting", i, obj("sighting", sighting_of_ref=i["id"], count=3))
    # relationship to a revoked malware object does not count
    i = ind("revoked-threat", "45.3.0.8")
    case("none", i, rel("indicates", i, dead))
    # only contained in a report -> contextless (thin with --count-container-refs)
    i = ind("report-only", "45.3.0.9")
    case("none", i, obj("report", name="Report", published=ts(-20),
                        report_types=["threat-report"], object_refs=[i["id"]]))
    return objs, expected


# --------------------------------------------------------------------------
SCO_NS = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")


def det_id(kind, props):
    """Deterministic SCO id (STIX 2.1 section 2.9) for simple test objects."""
    text = json.dumps(props, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{kind}--{uuid.uuid5(SCO_NS, text)}"


def overlap_cases():
    """One case per overlap/hash finding plus negative cases.

    Returns (objects, {x_case: set of expected new codes}); objects whose case
    is not listed must not get any of the new codes.
    """
    author_a, author_b = author(), author()
    author_b["name"] = "Partner CERT (fictional)"
    md5, sha1 = "0" * 31 + "a", "1" * 39 + "b"
    sha_a, sha_b, sha_c = "2" * 63 + "c", "3" * 63 + "d", "4" * 63 + "e"

    def ind(case, pattern, who=author_a, **kw):
        d = {"type": "indicator", "spec_version": "2.1", "id": sid("indicator"),
             "created": ts(-20), "modified": ts(-20), "created_by_ref": who["id"],
             "object_marking_refs": [TLP1_GREEN], "name": case, "pattern": pattern,
             "pattern_type": "stix", "valid_from": ts(-20), "valid_until": ts(200),
             "labels": ["malicious-activity"], "x_case": case}
        d.update(kw)
        return d

    def sco(case, kind, deterministic=True, **props):
        sid_ = det_id(kind, {k: props[k] for k in props if k in ("value", "hashes")}) \
            if deterministic else sid(kind)
        if kind == "file" and "hashes" in props:  # MD5 is the preferred hash for the ID
            h = props["hashes"]
            pref = next(k for k in ("MD5", "SHA-1", "SHA-256", "SHA-512") if k in h)
            sid_ = det_id("file", {"hashes": {pref: h[pref]}}) if deterministic else sid_
        return {"type": kind, "spec_version": "2.1", "id": sid_, "x_case": case,
                "object_marking_refs": [TLP1_GREEN], **props}

    objs = [author_a, author_b]
    # 1. INDICATOR_DUPLICATE: same author, same value after normalisation
    objs += [ind("dup-1", "[domain-name:value = 'Evil.Example.org.']"),
             ind("dup-2", "[domain-name:value='evil.example.org']")]
    # 2. VALUE_MULTIPLE_SOURCES: same IPv6 value from two authors
    objs += [ind("multi-src-a", "[ipv6-addr:value = '2001:DB8:0:0::1']"),
             ind("multi-src-b", "[ipv6-addr:value = '2001:db8::1']", who=author_b)]
    # 3. SCO_DUPLICATE (+ SCO_ID_NOT_DETERMINISTIC on the random one)
    objs += [sco("sco-dup-det", "domain-name", value="dup.lhnetworks.nl"),
             sco("sco-dup-random", "domain-name", deterministic=False, value="dup.lhnetworks.nl")]
    # 4. HASH_COVERED_BY_MULTIHASH: single SHA256 covered by an OR multihash
    objs += [ind("multihash", f"[file:hashes.MD5 = '{md5}' OR file:hashes.'SHA-1' = '{sha1}' "
                              f"OR file:hashes.'SHA-256' = '{sha_a}']"),
             ind("covered-single", f"[file:hashes.SHA256 = '{sha_a.upper()}']",
                 valid_until=ts(100))]
    # 5. HASH_PAIRING_CONFLICT: same MD5 with two different SHA-256 values
    md5_x = "5" * 31 + "f"
    objs += [sco("conflict-file", "file", hashes={"MD5": md5_x, "SHA-256": sha_b}),
             ind("conflict-indicator",
                 f"[file:hashes.MD5 = '{md5_x}'] OR [file:hashes.'SHA-256' = '{sha_c}']")]
    # --- negative cases -------------------------------------------------------
    # a. same SCO value, different authors -> no SCO_DUPLICATE (multiple sources instead)
    objs += [sco("neg-sco-author-a", "url", value="https://lhnetworks.nl/a",
                 x_opencti_created_by_ref=author_a["id"]),
             sco("neg-sco-author-b", "url", deterministic=False, value="https://lhnetworks.nl/a",
                 x_opencti_created_by_ref=author_b["id"])]
    # b. AND pattern with hashes is not a multihash: nothing covered, no conflict
    md5_and, sha_and = "6" * 31 + "a", "7" * 63 + "b"
    objs += [ind("neg-and-pattern",
                 f"[file:hashes.MD5 = '{md5_and}' AND file:hashes.'SHA-256' = '{sha_and}']"),
             ind("neg-and-single", f"[file:hashes.'SHA-256' = '{sha_and}']"),
             sco("neg-and-file", "file", hashes={"MD5": md5_and, "SHA-256": "8" * 64})]
    # c. revoked duplicate
    objs += [ind("neg-revoked-live", "[ipv4-addr:value = '45.5.0.1']"),
             ind("neg-revoked-dead", "[ipv4-addr:value = '45.5.0.1']", revoked=True)]
    # d. two versions of the same indicator
    v1 = ind("neg-versions", "[ipv4-addr:value = '45.5.0.2']", modified=ts(-20))
    v2 = dict(v1, modified=ts(-10), description="Updated version of the same indicator")
    objs += [v1, v2]

    expected = {
        "dup-1": {"INDICATOR_DUPLICATE"}, "dup-2": {"INDICATOR_DUPLICATE"},
        "multi-src-a": {"VALUE_MULTIPLE_SOURCES"}, "multi-src-b": {"VALUE_MULTIPLE_SOURCES"},
        "sco-dup-det": {"SCO_DUPLICATE"},
        "sco-dup-random": {"SCO_DUPLICATE", "SCO_ID_NOT_DETERMINISTIC"},
        "covered-single": {"HASH_COVERED_BY_MULTIHASH"},
        "conflict-file": {"HASH_PAIRING_CONFLICT"},
        "conflict-indicator": {"HASH_PAIRING_CONFLICT"},
        "neg-sco-author-a": {"VALUE_MULTIPLE_SOURCES"},
        "neg-sco-author-b": {"VALUE_MULTIPLE_SOURCES", "SCO_ID_NOT_DETERMINISTIC"},
    }
    return objs, expected


# --------------------------------------------------------------------------
def consistency_cases():
    """One case per consistency/completeness finding plus negative cases.

    Returns (objects, {x_case: set of expected codes}, group-level expectations).
    """
    ident = author()
    base_time = ts(-15)

    def sdo(case, kind, **kw):
        d = {"type": kind, "spec_version": "2.1", "id": sid(kind), "created": base_time,
             "modified": base_time, "created_by_ref": ident["id"],
             "object_marking_refs": [TLP1_GREEN], "x_case": case}
        d.update(kw)
        return d

    def sco(case, kind, **props):
        key = {k: props[k] for k in ("value", "number") if k in props}
        return {"type": kind, "spec_version": "2.1", "id": det_id(kind, key), "x_case": case,
                "object_marking_refs": [TLP1_GREEN], **props}

    phases = [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]
    objs = [ident]
    # --- locations
    objs += [sdo("loc-country-uk", "location", name="United Kingdom", country="UK"),
             sdo("loc-mismatch", "location", name="Germany", country="FR"),
             sdo("loc-admin-invalid", "location", name="Somewhere", country="NL",
                 administrative_area="NL-XX"),
             sdo("loc-dup-1", "location", name="Netherlands", country="nl"),
             sdo("loc-dup-2", "location", name="The Netherlands", country="NL"),
             sdo("loc-dup-3", "location", name="Holland"),
             sdo("neg-loc-valid", "location", name="Belgium", country="BE",
                 administrative_area="BE-VAN"),
             sdo("neg-loc-kosovo", "location", name="Kosovo", country="XK"),
             sdo("neg-loc-city", "location", name="Amsterdam", city="Amsterdam", country="NL",
                 x_opencti_location_type="City")]
    # --- vocabularies
    objs += [sdo("vocab-variant", "malware", name="Locky", is_family=True,
                 malware_types=["Ransomware"], description="Ransomware family seen in 2016"),
             sdo("neg-vocab-custom", "tool", name="Custom tool", tool_types=["custom-thing"],
                 description="Tool with a custom tool type value")]
    # --- indicator vs observable
    ip_obs = sco("ind-obs-target", "ipv4-addr", value="45.6.0.2")
    ind = sdo("ind-obs-mismatch", "indicator", name="ip", pattern="[ipv4-addr:value = '45.6.0.1']",
              pattern_type="stix", valid_from=base_time)
    v6_obs = sco("neg-ind-obs-target", "ipv6-addr", value="2001:db8::7")
    ind_ok = sdo("neg-ind-obs-match", "indicator", name="ip6",
                 pattern="[ipv6-addr:value = '2001:DB8:0::7']", pattern_type="stix",
                 valid_from=base_time)
    objs += [ip_obs, ind, v6_obs, ind_ok,
             sdo("rel-1", "relationship", relationship_type="based-on", source_ref=ind["id"],
                 target_ref=ip_obs["id"]),
             sdo("rel-2", "relationship", relationship_type="based-on", source_ref=ind_ok["id"],
                 target_ref=v6_obs["id"])]
    # --- external references, CVE, ATT&CK
    objs += [sdo("extref-cve-invalid", "vulnerability", name="CVE-2024-1234",
                 description="Vulnerability with a malformed CVE reference",
                 external_references=[{"source_name": "cve", "external_id": "CVE-24-1"}]),
             sdo("vuln-cve-missing", "vulnerability", name="CVE-2023-9999",
                 description="Vulnerability without a CVE reference",
                 external_references=[{"source_name": "vendor", "url": "https://lhnetworks.nl/a"}]),
             sdo("extref-attack-invalid", "attack-pattern", name="Phishing",
                 description="Phishing technique", kill_chain_phases=phases,
                 external_references=[{"source_name": "mitre-attack", "external_id": "T12345"}]),
             sdo("extref-url-invalid", "report", name="Report", published=base_time,
                 report_types=["threat-report"], object_refs=[ident["id"]],
                 description="Report with a broken link",
                 external_references=[{"source_name": "blog", "url": "lhnetworks.nl/report"}]),
             sdo("extref-dup", "campaign", name="Campaign", description="Campaign",
                 first_seen=base_time,
                 external_references=[{"source_name": "blog", "url": "https://lhnetworks.nl/c"},
                                      {"source_name": "blog", "url": "https://lhnetworks.nl/c"}]),
             sdo("extref-source-variant", "attack-pattern", name="Valid accounts",
                 description="Valid accounts technique", kill_chain_phases=phases,
                 external_references=[{"source_name": "MITRE ATT&CK", "external_id": "T1078"}])]
    # --- kill chains
    objs += [sdo("kc-name-variant", "attack-pattern", name="KC name", description="Kill chain name",
                 external_references=[{"source_name": "mitre-attack", "external_id": "T1566"}],
                 kill_chain_phases=[{"kill_chain_name": "MITRE ATT&CK",
                                     "phase_name": "initial-access"}]),
             sdo("kc-phase-unknown", "attack-pattern", name="KC phase", description="Kill chain phase",
                 external_references=[{"source_name": "mitre-attack", "external_id": "T1190"}],
                 kill_chain_phases=[{"kill_chain_name": "mitre-attack",
                                     "phase_name": "initial-acces"}]),
             sdo("kc-format", "attack-pattern", name="KC format", description="Kill chain format",
                 external_references=[{"source_name": "mitre-attack", "external_id": "T1204"}],
                 kill_chain_phases=[{"kill_chain_name": "lockheed-martin-cyber-kill-chain",
                                     "phase_name": "Delivery"}]),
             sdo("neg-kc-old-and-new", "attack-pattern", name="KC ok", description="Old and new tactics",
                 external_references=[{"source_name": "mitre-attack", "external_id": "T1027"}],
                 kill_chain_phases=[{"kill_chain_name": "mitre-attack", "phase_name": "defense-evasion"},
                                    {"kill_chain_name": "mitre-attack", "phase_name": "stealth"}])]
    # --- observable values
    objs += [sco("obs-domain-invalid", "domain-name", value="bad..lhnetworks.nl"),
             sco("obs-tld-unknown", "domain-name", value="evil.notatld"),
             sco("obs-email-invalid", "email-addr", value="not-an-email"),
             sco("obs-url-invalid", "url", value="lhnetworks.nl/path"),
             sco("obs-asn-invalid", "autonomous-system", number=5000000000),
             sco("neg-obs-valid", "domain-name", value="www.lhnetworks.nl")]
    # --- completeness and duplicate identities
    objs += [sdo("incomplete", "threat-actor", name="Unknown actor"),
             sdo("neg-complete", "threat-actor", name="Known actor", threat_actor_types=["crime-syndicate"],
                 aliases=["KA"], description="Financially motivated group"),
             dict(author(), name="ACME Corp", x_case="identity-dup-1"),
             dict(author(), name="acme corp", x_case="identity-dup-2")]

    expected = {
        "loc-country-uk": {"LOCATION_COUNTRY_INVALID"},
        "loc-mismatch": {"LOCATION_NAME_COUNTRY_MISMATCH"},
        "loc-admin-invalid": {"LOCATION_ADMIN_AREA_INVALID"},
        "loc-dup-1": {"LOCATION_DUPLICATE"}, "loc-dup-2": {"LOCATION_DUPLICATE"},
        "loc-dup-3": {"LOCATION_DUPLICATE"},
        "vocab-variant": {"VOCAB_VARIANT"},
        "ind-obs-mismatch": {"INDICATOR_OBSERVABLE_MISMATCH"},
        "extref-cve-invalid": {"EXTREF_CVE_INVALID"},
        "vuln-cve-missing": {"VULN_CVE_REFERENCE_MISSING"},
        "extref-attack-invalid": {"EXTREF_ATTACK_ID_INVALID"},
        "extref-url-invalid": {"EXTREF_URL_INVALID"},
        "extref-dup": {"EXTREF_DUPLICATE"},
        "kc-name-variant": {"KILL_CHAIN_NAME_VARIANT"},
        "kc-phase-unknown": {"KILL_CHAIN_PHASE_UNKNOWN"},
        "kc-format": {"KILL_CHAIN_FORMAT"},
        "obs-domain-invalid": {"OBSERVABLE_DOMAIN_INVALID"},
        "obs-tld-unknown": {"OBSERVABLE_TLD_UNKNOWN"},
        "obs-email-invalid": {"OBSERVABLE_EMAIL_INVALID"},
        "obs-url-invalid": {"OBSERVABLE_URL_INVALID"},
        "obs-asn-invalid": {"OBSERVABLE_ASN_INVALID"},
        "incomplete": {"INCOMPLETE_OBJECT"},
    }
    groups = {"LOCATION_NAME_VARIANTS": 1, "EXTREF_SOURCE_VARIANTS": 1}
    return objs, expected, groups


# --------------------------------------------------------------------------
def url_pattern_cases():
    """URL spelling and pattern object paths: one case per finding plus negative cases.

    Returns (objects, {x_case: set of expected codes}).
    """
    ident = author()
    base_time = ts(-15)

    def sco(case, value, **kw):
        return {"type": "url", "spec_version": "2.1", "id": det_id("url", {"value": value}),
                "value": value, "object_marking_refs": [TLP1_GREEN], "x_case": case, **kw}

    def ind(case, pattern):
        return {"type": "indicator", "spec_version": "2.1", "id": sid("indicator"),
                "created": base_time, "modified": base_time, "created_by_ref": ident["id"],
                "object_marking_refs": [TLP1_GREEN], "name": case, "pattern": pattern,
                "pattern_type": "stix", "valid_from": base_time, "x_case": case}

    def report(case, url):
        return {"type": "report", "spec_version": "2.1", "id": sid("report"),
                "created": base_time, "modified": base_time, "created_by_ref": ident["id"],
                "object_marking_refs": [TLP1_GREEN], "name": case, "published": base_time,
                "report_types": ["threat-report"], "object_refs": [ident["id"]],
                "description": "Report with a link", "x_case": case,
                "external_references": [{"source_name": "blog", "url": url}]}

    sha256 = "5d41402abc4b2a76b9719d911017c592" * 2
    objs = [ident,
            sco("url-edge-lead", "|https://shop.example.nl/"),
            sco("url-edge-trail", "https://shop.example.nl/a "),
            sco("url-doubled", "https://https://shop.example.nl/"),
            sco("url-scheme-dot", "http.//shop.example.nl/"),
            sco("url-unencoded", "https://shop.example.nl/a b<c>"),
            sco("url-pipe", "https://shop.example.nl/a|b"),
            sco("url-defanged", "hxxps://shop[.]example.nl/"),
            sco("neg-url-defanged-flag", "hxxps://shop[.]example.nl/x", defanged=True),
            sco("neg-url-apostrophe", "https://shop.example.nl/it's"),
            sco("neg-url-encoded", "https://shop.example.nl/a%20b?q=%7C"),
            sco("neg-url-localhost", "http://localhost:8080/x"),
            ind("ind-url-edge", "[url:value = ' https://shop.example.nl/']"),
            ind("ind-url-localhost", "[url:value = 'http://localhost:8080/x']"),
            ind("ind-path-type", "[hostname:value = 'shop.example.nl']"),
            ind("ind-path-prop", "[url:valeu = 'https://shop.example.nl/']"),
            ind("ind-path-ref", "[network-traffic:dst_ref.valeu = '198.51.100.7']"),
            ind("ind-path-ext", "[file:extensions.'tcp-ext'.src_flags_hex = '02']"),
            ind("ind-path-custom", "[x-acme-host:name = 'a' AND url:x_note = 'b']"),
            ind("neg-ind-paths",
                f"[file:hashes.'SHA-256' = '{sha256}' AND "
                "file:extensions.'windows-pebinary-ext'.sections[*].name = '.text' AND "
                "network-traffic:dst_ref.value = '198.51.100.7' AND "
                "email-message:to_refs[*].value = 'info@shop.example.nl' AND "
                "process:image_ref.name = 'tool.exe' AND "
                "windows-registry-key:values[*].data = 'x']"),
            report("extref-doubled", "https://https://shop.example.nl/r"),
            report("neg-extref-ok", "https://shop.example.nl/r?id=1")]
    expected = {
        "url-edge-lead": {"URL_EDGE_CHARACTER"},
        "url-edge-trail": {"URL_EDGE_CHARACTER"},
        "url-doubled": {"URL_SCHEME_MALFORMED"},
        "url-scheme-dot": {"URL_SCHEME_MALFORMED"},
        "url-unencoded": {"URL_NOT_PERCENT_ENCODED"},
        "url-pipe": {"URL_PIPE_CHARACTER"},
        "url-defanged": {"URL_DEFANGED"},
        "ind-url-edge": {"URL_EDGE_CHARACTER"},
        "ind-url-localhost": {"FP_RESERVED_DOMAIN"},
        "ind-path-type": {"PATTERN_OBJECT_TYPE_UNKNOWN"},
        "ind-path-prop": {"PATTERN_PROPERTY_UNKNOWN"},
        "ind-path-ref": {"PATTERN_PROPERTY_UNKNOWN"},
        "ind-path-ext": {"PATTERN_PROPERTY_UNKNOWN"},
        "ind-path-custom": {"PATTERN_CUSTOM_PATH"},
        "extref-doubled": {"URL_SCHEME_MALFORMED"},
    }
    return objs, expected


def validator_cases():
    """Interplay with the OASIS validator: crashing best-practice checks, checks that
    must stay active, and validator warnings that duplicate checks of this tool.

    Returns (objects, {x_case: set of expected codes}). Negative cases expect nothing.
    """
    ident = author()

    def sdo(case, kind, **kw):
        d = {"type": kind, "spec_version": "2.1", "id": sid(kind), "created": ts(-30),
             "modified": ts(-30), "created_by_ref": ident["id"],
             "object_marking_refs": [TLP1_GREEN], "x_case": case}
        d.update(kw)
        return d

    objs = [ident,
            # best-practice checks of the validator crash on these (upstream #260, #261)
            sdo("country-int", "location", name="x", country=5),
            sdo("phase-missing", "attack-pattern", name="T1",
                kill_chain_phases=[{"kill_chain_name": "mitre-attack"}]),
            # validator warnings duplicated by this tool's own checks
            sdo("country-xx", "location", name="xx", country="XX"),
            sdo("kill-chain-variant", "attack-pattern", name="T2",
                kill_chain_phases=[{"kill_chain_name": "MITRE ATT&CK", "phase_name": "execution"}]),
            {"type": "ipv4-addr", "spec_version": "2.1", "id": sid("ipv4-addr"), "value": "45.9.0.2",
             "object_marking_refs": [TLP1_GREEN], "x_case": "sco-uuid4"},
            # a validator check that is skipped when any check is disabled (vocabulary 227)
            sdo("infra-vocab", "infrastructure", name="i", infrastructure_types=["not-in-vocab"]),
            # relationship types: only this tool's check (based-on SCO is accepted)
            ]
    expected = {
        "country-int": {"STIX_SCHEMA", "VALIDATOR_CHECK_FAILED"},
        "phase-missing": {"STIX_SCHEMA", "VALIDATOR_CHECK_FAILED"},
        "country-xx": {"LOCATION_COUNTRY_INVALID"},
        "kill-chain-variant": {"KILL_CHAIN_NAME_VARIANT"},
        "sco-uuid4": {"SCO_ID_NOT_DETERMINISTIC"},
        "infra-vocab": {"STIX_BEST_PRACTICE"},
    }
    return objs, expected


# --------------------------------------------------------------------------
def timeline_cases():
    """Validity periods and locations strict STIX 2.1 consumers refuse.

    Returns (objects, {x_case: set of expected codes}). Negative cases expect nothing.
    """
    ident = author()
    t1, t2 = ts(-20), ts(-10)

    def sdo(case, kind, **kw):
        d = {"type": kind, "spec_version": "2.1", "id": sid(kind), "created": ts(-30),
             "modified": ts(-30), "created_by_ref": ident["id"],
             "object_marking_refs": [TLP1_GREEN], "x_case": case}
        d.update(kw)
        return d

    mal = sdo("malware-ok", "malware", name="m", is_family=True)
    tool = sdo("tool-ok", "tool", name="t")
    ip = {"type": "ipv4-addr", "spec_version": "2.1", "id": det_id("ipv4-addr", {"value": "45.9.0.1"}),
          "value": "45.9.0.1", "object_marking_refs": [TLP1_GREEN]}
    ind = sdo("indicator-ok", "indicator", pattern="[ipv4-addr:value = '45.9.0.1']",
              pattern_type="stix", valid_from=t1)

    def rel(case, **kw):
        return sdo(case, "relationship", relationship_type="uses", source_ref=mal["id"],
                   target_ref=tool["id"], **kw)

    def nt(case, **kw):
        props = {"protocols": ["tcp"], "src_ref": ip["id"], **kw}
        return {"type": "network-traffic", "spec_version": "2.1",
                "id": det_id("network-traffic", {k: props[k] for k in ("start", "end", "src_ref",
                                                                       "protocols") if k in props}),
                "x_case": case, "object_marking_refs": [TLP1_GREEN], **props}

    asia_city = sdo("loc-asia-city", "location", city="Asia")
    objs = [ident, mal, tool, ip, ind, asia_city,
            rel("rel-stop-equals-start", start_time=t1, stop_time=t1),
            rel("rel-stop-before-start", start_time=t2, stop_time=t1),
            sdo("sighting-last-before-first", "sighting", sighting_of_ref=ind["id"],
                first_seen=t2, last_seen=t1),
            sdo("campaign-last-before-first", "campaign", name="c", first_seen=t2, last_seen=t1),
            sdo("infra-last-before-first", "infrastructure", name="i", first_seen=t2, last_seen=t1),
            sdo("intrusion-set-last-before-first", "intrusion-set", name="is", first_seen=t2,
                last_seen=t1),
            sdo("malware-last-before-first", "malware", name="m2", is_family=False,
                first_seen=t2, last_seen=t1),
            sdo("actor-last-before-first", "threat-actor", name="a", first_seen=t2, last_seen=t1),
            sdo("indicator-until-equals-from", "indicator", pattern="[ipv4-addr:value = '45.9.0.2']",
                pattern_type="stix", valid_from=t1, valid_until=t1),
            sdo("observed-last-before-first", "observed-data", first_observed=t2,
                last_observed=t1, number_observed=1, object_refs=[ip["id"]]),
            nt("nt-end-before-start", start=t2, end=t1, is_active=False),
            nt("nt-active-with-end", start=t1, end=t2, is_active=True),
            sdo("loc-asia-name", "location", name="Asia", x_opencti_location_type="Region"),
            sdo("note-on-invalid-location", "note", content="Seen in Asia",
                object_refs=[asia_city["id"]]),
            # negative cases
            rel("neg-rel-ok", start_time=t1, stop_time=t2),
            sdo("neg-sighting-equal", "sighting", sighting_of_ref=ind["id"], first_seen=t1,
                last_seen=t1),
            sdo("neg-campaign-equal", "campaign", name="c2", first_seen=t1, last_seen=t1),
            nt("neg-nt-ok", start=t1, end=t1, is_active=False),
            sdo("neg-loc-region-ok", "location", name="Asia", region="asia"),
            sdo("neg-loc-city-ok", "location", name="Amsterdam", city="Amsterdam", country="NL")]
    order = {"TIMESTAMP_ORDER"}
    expected = {
        "rel-stop-equals-start": order, "rel-stop-before-start": order,
        "sighting-last-before-first": order, "campaign-last-before-first": order,
        "infra-last-before-first": order, "intrusion-set-last-before-first": order,
        "malware-last-before-first": order, "actor-last-before-first": order,
        "indicator-until-equals-from": order, "observed-last-before-first": order,
        "nt-end-before-start": order, "nt-active-with-end": {"NETWORK_TRAFFIC_ACTIVE_END"},
        "loc-asia-city": {"LOCATION_WRONG_FIELD"}, "loc-asia-name": {"LOCATION_WRONG_FIELD"},
        "note-on-invalid-location": {"REFERENCE_TO_INVALID_OBJECT"},
    }
    return objs, expected


# --------------------------------------------------------------------------
def language_cases():
    """Objects with prose in several languages; returns (objects, expected) where
    expected maps object id -> set of (code, path) the language check must report."""
    ident = author()
    created = ts(-30)

    def base(kind, **kw):
        return {"type": kind, "spec_version": "2.1", "id": sid(kind), "created": created,
                "modified": created, "created_by_ref": ident["id"],
                "object_marking_refs": [TLP1_GREEN], **kw}

    en = ("The group sends spear-phishing e-mails with malicious attachments to ministries "
          "and research institutes in Europe.")
    nl = ("De groep stuurt gerichte phishingmails met kwaadaardige bijlagen naar ministeries "
          "en onderzoeksinstellingen in Europa.")
    fr = ("Le groupe envoie des courriels d'hameçonnage ciblés avec des pièces jointes "
          "malveillantes aux ministères européens.")
    de = ("Die Gruppe verschickt gezielte Phishing-E-Mails mit schädlichen Anhängen an "
          "Ministerien und Forschungsinstitute in Europa.")
    ru = "Группа рассылает целевые фишинговые письма с вредоносными вложениями министерствам Европы."
    zh = "该组织向欧洲各部委和研究机构发送带有恶意附件的鱼叉式网络钓鱼邮件。"
    es = ("El grupo envía correos electrónicos de phishing dirigidos con archivos adjuntos "
          "maliciosos a ministerios europeos.")
    objs, exp = [ident], {}

    def add(obj, *found):
        objs.append(obj)
        exp[obj["id"]] = set(found)
        return obj

    add(base("malware", name="ExampleRAT", is_family=True, description=en))
    add(base("malware", name="ExampleLoader", is_family=True, description=nl),
        ("LANGUAGE_NOT_PREFERRED", "description"))
    add(base("intrusion-set", name="Example Group", description=fr, lang="fr"),
        ("LANGUAGE_NOT_PREFERRED", "description"))
    add(base("campaign", name="Example Campaign", description=de, lang="en"),
        ("LANGUAGE_NOT_PREFERRED", "description"), ("LANGUAGE_TAG_MISMATCH", "lang"))
    add(base("note", content=ru, object_refs=[ident["id"]]),
        ("LANGUAGE_NOT_PREFERRED", "content"))
    add(base("opinion", opinion="agree", explanation=zh, object_refs=[ident["id"]]),
        ("LANGUAGE_NOT_PREFERRED", "explanation"))
    add(base("attack-pattern", name="Spearphishing Attachment", description=en,
             external_references=[{"source_name": "example", "description": es}]),
        ("LANGUAGE_NOT_PREFERRED", "external_references[0].description"))
    # negative cases
    add(base("tool", name="ExampleTool", description=nl, lang="zxx"))  # no linguistic content
    add(base("tool", name="ShortDutch", description="Kwaadaardige software"))  # too short
    add(base("indicator", name="ioc-text", pattern_type="stix", valid_from=created,
             pattern="[ipv4-addr:value = '198.51.100.7']",
             description="C2 198.51.100.7 hxxp://bad[.]example/x d41d8cd98f00b204e9800998ecf8427f "
                         "indicator--6f1c2a7e-3b9d-4c51-8a0e-2d7f4b9c1e03 CVE-2024-12345 T1566.001"))
    add(base("report", name="Example report", published=created, object_refs=[ident["id"]],
             description=en + " See https://lhnetworks.nl/blog/een-nederlandse-titel-hier for the details."))
    objs.append({"type": "language-content", "spec_version": "2.1", "id": sid("language-content"),
                 "created": created, "modified": created, "object_ref": objs[1]["id"],
                 "object_modified": created, "contents": {"nl": {"description": nl}}})
    # only the latest version counts: Dutch in the old version, English in the new one
    old = base("threat-actor", name="Example Actor", threat_actor_types=["spy"], description=nl)
    new = {**old, "modified": ts(-1), "description": en}
    objs.append(old)
    add(new)
    return objs, exp


def language_scope_cases():
    """Prose outside description/content: campaign objective, goals, contact
    information, marking statements, extension-definition descriptions, custom
    properties (x_ and toplevel-property-extension) and property extensions, on SDOs
    and SCOs. Returns (objects, expected) like language_cases()."""
    ident = author()
    created = ts(-30)

    def base(kind, **kw):
        return {"type": kind, "spec_version": "2.1", "id": sid(kind), "created": created,
                "modified": created, "created_by_ref": ident["id"],
                "object_marking_refs": [TLP1_GREEN], **kw}

    def sco(kind, **kw):
        return {"type": kind, "spec_version": "2.1", "id": sid(kind), **kw}

    en = ("The group sends spear-phishing e-mails with malicious attachments to ministries "
          "and research institutes in Europe.")
    nl = ("De groep stuurt gerichte phishingmails met kwaadaardige bijlagen naar ministeries "
          "en onderzoeksinstellingen in Europa.")
    fr = ("Le groupe envoie des courriels d'hameçonnage ciblés avec des pièces jointes "
          "malveillantes aux ministères européens.")
    de = ("Die Gruppe verschickt gezielte Phishing-E-Mails mit schädlichen Anhängen an "
          "Ministerien und Forschungsinstitute in Europa.")
    es = ("El grupo envía correos electrónicos de phishing dirigidos con archivos adjuntos "
          "maliciosos a ministerios europeos.")
    ext_id = sid("extension-definition")
    objs, exp = [ident], {}

    def add(obj, *found):
        objs.append(obj)
        exp[obj["id"]] = set(found)
        return obj

    nf = "LANGUAGE_NOT_PREFERRED"
    add(base("campaign", name="Example Campaign", objective=nl), (nf, "objective"))
    add(base("intrusion-set", name="Example Set", goals=[en, fr]), (nf, "goals[1]"))
    add(base("threat-actor", name="Example Actor", threat_actor_types=["spy"], goals=[de]),
        (nf, "goals[0]"))
    add(base("identity", name="Example CERT", identity_class="organization",
             contact_information=nl), (nf, "contact_information"))
    add(base("malware", name="ExampleRAT", is_family=True, x_opencti_description=nl,
             x_example_analysis={"summary": {"text": de}, "score": 70, "verified": True}),
        (nf, "x_opencti_description"), (nf, "x_example_analysis.summary.text"))
    # custom property without x_ prefix (toplevel-property-extension), also with lang: en
    add(base("indicator", name="ioc", pattern_type="stix", valid_from=created, lang="en",
             pattern="[ipv4-addr:value = '198.51.100.7']", analyst_comment=es),
        (nf, "analyst_comment"), ("LANGUAGE_TAG_MISMATCH", "lang"))
    add(base("tool", name="ExampleTool", extensions={
        ext_id: {"extension_type": "property-extension", "assessment": fr}}),
        (nf, f"extensions.{ext_id}.assessment"))
    add({"type": "marking-definition", "spec_version": "2.1", "id": sid("marking-definition"),
         "created": created, "created_by_ref": ident["id"], "definition_type": "statement",
         "definition": {"statement": nl}}, (nf, "definition.statement"))
    add({"type": "extension-definition", "spec_version": "2.1", "id": ext_id,
         "created": created, "modified": created, "created_by_ref": ident["id"],
         "name": "Example extension", "schema": "https://example.org/schema.json",
         "version": "1.0.0", "extension_types": ["property-extension"], "description": de},
        (nf, "description"))
    add(sco("domain-name", value="example.org", x_opencti_description=nl),
        (nf, "x_opencti_description"))
    # negative cases
    add(base("malware", name=nl, aliases=[fr, de], is_family=True,
             x_example_note=en, x_example_refs=[ident["id"]]))  # names, English, ids
    add(base("location", name="Example HQ", country="NL", street_address=nl))  # address
    add(base("opinion", opinion="strongly-disagree", explanation=en, object_refs=[ident["id"]]))
    add(sco("email-message", is_multipart=False, subject=nl, body=fr))  # observed text
    add(sco("file", name="archive.zip", extensions={"archive-ext": {"comment": nl}}))
    add(base("tool", name="Deep", x_deep={"a": {"b": {"c": {"d": {"e": {"f": {"g": nl}}}}}}}))
    add(base("course-of-action", name="Unlabelled", lang="zxx", x_example_text=nl,
             extensions={ext_id: {"extension_type": "property-extension", "assessment": fr}}))
    return objs, exp


def compare_cases():
    """Two datasets A and B for `stix-dq compare` with one case per match outcome.

    Returns (objects_a, objects_b, expected) where expected maps the id of an
    object in A (or in B for only_in_b) to (status, extra) and holds totals.
    """
    import copy
    ident = author()
    old, mid, new = ts(-40), ts(-20), ts(-5)

    def base(kind, modified=old, **kw):
        return {"type": kind, "spec_version": "2.1", "id": sid(kind), "created": old,
                "modified": modified, "created_by_ref": ident["id"],
                "object_marking_refs": [TLP1_GREEN], **kw}

    def sco(kind, **kw):
        return {"type": kind, "spec_version": "2.1", "id": sid(kind), **kw}

    def ind(pattern, **kw):
        return base("indicator", pattern=pattern, pattern_type="stix", valid_from=old, **kw)

    a, b, exp = [], [], {}

    def both(obj_a, obj_b, status, extra=None):
        a.append(obj_a)
        b.append(obj_b)
        exp[obj_a["id"]] = (status, extra)

    # layer 1: identical (also with other property order and label order)
    both(ident, copy.deepcopy(ident), "identical")
    mal = base("malware", name="ExampleRAT", is_family=True)
    both(mal, copy.deepcopy(mal), "identical")
    i1 = ind("[ipv4-addr:value = '198.51.100.1']", labels=["c2", "botnet"])
    i1_b = dict(reversed(list(copy.deepcopy(i1).items())))
    i1_b["labels"] = ["botnet", "c2"]
    both(i1, i1_b, "identical")
    rel = base("relationship", relationship_type="indicates", source_ref=i1["id"],
               target_ref=mal["id"])
    both(rel, copy.deepcopy(rel), "identical")
    # A holds two versions; the latest one equals B -> identical
    v_old = base("threat-actor", name="Example Actor", threat_actor_types=["crime-syndicate"])
    v_new = {**copy.deepcopy(v_old), "modified": mid, "aliases": ["EA"]}
    a.append(v_old)
    both(v_new, copy.deepcopy(v_new), "identical")

    # layer 2: same id, different content
    i2 = ind("[domain-name:value = 'c2.example']", confidence=60)
    both(i2, {**copy.deepcopy(i2), "modified": new, "confidence": 85}, "different",
         ("b", "confidence"))
    m2 = base("malware", modified=new, name="ExampleLoader", is_family=True, labels=["x"])
    both(m2, {**copy.deepcopy(m2), "modified": old, "labels": ["y"]}, "different",
         ("a", "labels"))
    m3 = base("malware", name="ExampleWiper", is_family=True, description="first text")
    both(m3, {**copy.deepcopy(m3), "description": "edited text"}, "different",
         ("same", "description"))
    # B only has an older version of an object of A -> A newer
    tool_old = base("tool", name="ExampleTool")
    tool_new = {**copy.deepcopy(tool_old), "modified": mid, "description": "now described"}
    a.append(tool_new)
    b.append(tool_old)
    exp[tool_new["id"]] = ("different", ("a", "description"))

    # layer 3: other id, same content key
    both(sco("ipv4-addr", value="198.51.100.7"), sco("ipv4-addr", value="198.51.100.7/32"),
         "matched_on_content", "sco_value")
    both(sco("domain-name", value="Update-Check.Example."),
         sco("domain-name", value="update-check.example"), "matched_on_content", "sco_value")
    both(sco("file", hashes={"MD5": "d41d8cd98f00b204e9800998ecf8427f"}),
         sco("file", hashes={"MD5": "D41D8CD98F00B204E9800998ECF8427F",
                             "SHA-256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}),
         "matched_on_content", "sco_value")
    both(ind("[url:value = 'http://bad.example/x']"),
         ind("[url:value='http://BAD.example/x']"), "matched_on_content", "pattern")
    both(base("intrusion-set", name="Example  Group"), base("intrusion-set", name="example group"),
         "matched_on_content", "type_name")
    # ambiguous: two objects in B with the same value
    amb = sco("domain-name", value="dup.example")
    a.append(amb)
    b.extend([sco("domain-name", value="dup.example"), sco("domain-name", value="dup.example")])
    exp[amb["id"]] = ("ambiguous", "sco_value")

    # not matched (negative cases)
    gone = ind("[ipv4-addr:value = '198.51.100.20']", valid_until=ts(-1))
    a.append(gone)
    exp[gone["id"]] = ("only_in_a", "expired")
    revoked = base("campaign", name="Old Campaign", revoked=True)
    a.append(revoked)
    exp[revoked["id"]] = ("only_in_a", "revoked")
    # same source/target under another id: relationships match by id only
    rel_b = {**copy.deepcopy(rel), "id": sid("relationship")}
    rel_a = {**copy.deepcopy(rel), "id": sid("relationship")}
    a.append(rel_a)
    b.append(rel_b)
    exp[rel_a["id"]] = ("only_in_a", None)
    exp[rel_b["id"]] = ("only_in_b", None)
    # same name, other type: no match
    n_a, n_b = base("malware", name="SharedName", is_family=False), base("tool", name="SharedName")
    a.append(n_a)
    b.append(n_b)
    exp[n_a["id"]] = ("only_in_a", None)
    exp[n_b["id"]] = ("only_in_b", None)
    # other value: no match
    v_a, v_b = sco("ipv4-addr", value="198.51.100.8"), sco("ipv4-addr", value="198.51.100.9")
    a.append(v_a)
    b.append(v_b)
    exp[v_a["id"]] = ("only_in_a", None)
    exp[v_b["id"]] = ("only_in_b", None)
    only_b = sco("url", value="http://only-b.example/")
    b.append(only_b)
    exp[only_b["id"]] = ("only_in_b", None)
    return a, b, exp


def large(n):
    random.seed(1)
    ids = [sid("identity") for _ in range(20)]
    objs = [{"type": "identity", "spec_version": "2.1", "id": i, "created": ts(-60),
             "modified": ts(-60), "name": "LH Networks B.V." if k == 0 else f"Org {k}",
             "identity_class": "organization"} for k, i in enumerate(ids)]
    mals = []
    for k in range(n // 50):
        m = {"type": "malware", "spec_version": "2.1", "id": sid("malware"), "created": ts(-30),
             "modified": ts(-30), "name": f"mal{k}", "is_family": True,
             "created_by_ref": random.choice(ids), "object_marking_refs": [TLP1_GREEN]}
        mals.append(m)
        objs.append(m)
    while len(objs) < n:
        ip = ".".join(str(random.randint(a, b)) for a, b in ((1, 223), (0, 255), (0, 255), (1, 254)))
        ind = {"type": "indicator", "spec_version": "2.1", "id": sid("indicator"),
               "created": ts(-30), "modified": ts(-30), "pattern": f"[ipv4-addr:value = '{ip}']",
               "pattern_type": "stix", "valid_from": ts(-30), "created_by_ref": random.choice(ids)}
        if random.random() < .9:
            ind["object_marking_refs"] = [TLP1_GREEN]
        if random.random() < .5:
            ind["labels"] = ["malicious-activity"]
        if random.random() < .3:
            ind["description"] = "Seen in campaign infrastructure"
        objs.append(ind)
        if random.random() < .4:
            objs.append({"type": "relationship", "spec_version": "2.1", "id": sid("relationship"),
                         "created": ts(-30), "modified": ts(-30), "relationship_type": "indicates",
                         "source_ref": ind["id"], "target_ref": random.choice(mals)["id"],
                         "created_by_ref": ind["created_by_ref"],
                         "object_marking_refs": [TLP1_GREEN]})
    return objs


def bundle(objs):
    return {"type": "bundle", "id": sid("bundle"), "objects": objs}


if __name__ == "__main__":
    kind, out = sys.argv[1], sys.argv[2]
    if kind == "basic":
        json.dump(bundle(basic()), open(out, "w"), indent=1)
    elif kind == "checks":
        json.dump(bundle(checks()), open(out, "w"), indent=1)
        if len(sys.argv) > 3:
            open(sys.argv[3], "w").write("# example warninglist\n8.8.8.0/24\ngoogle.com\n")
    elif kind == "overlap":
        json.dump(bundle(overlap_cases()[0]), open(out, "w"), indent=1)
    elif kind == "consistency":
        json.dump(bundle(consistency_cases()[0]), open(out, "w"), indent=1)
    elif kind == "timeline":
        json.dump(bundle(timeline_cases()[0]), open(out, "w"), indent=1)
    elif kind == "validator":
        json.dump(bundle(validator_cases()[0]), open(out, "w"), indent=1)
    elif kind == "urls":
        json.dump(bundle(url_pattern_cases()[0]), open(out, "w"), indent=1)
    elif kind == "language":
        json.dump(bundle(language_cases()[0]), open(out, "w"), indent=1, ensure_ascii=False)
    elif kind == "compare":
        objs_a, objs_b, _ = compare_cases()
        json.dump(bundle(objs_a), open(out, "w"), indent=1)
        json.dump(bundle(objs_b), open(sys.argv[3], "w"), indent=1)
    elif kind == "large":
        with gzip.open(out, "wt") as f:
            json.dump(bundle(large(int(sys.argv[3]) if len(sys.argv) > 3 else 200000)), f)
    else:
        sys.exit(__doc__)
