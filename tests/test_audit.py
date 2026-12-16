"""End-to-end tests: generate datasets, run the audit, compare findings.

Run with:  python3 -m pytest -q
"""
import csv
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
CLI = [sys.executable, "-m", "stix_data_quality"]
# run the package from the source tree (no install needed)
ENV = {**os.environ, "PYTHONPATH": os.pathsep.join(
    [str(SRC)] + ([os.environ["PYTHONPATH"]] if os.environ.get("PYTHONPATH") else []))}
sys.path.insert(0, str(SRC))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_datasets as gen  # noqa: E402


def run_audit(tmp_path, *inputs, extra=()):
    out = tmp_path / "report"
    cmd = [*CLI, "-i", *map(str, inputs), "-o", str(out),
           "-q", "--workers", "1", *extra]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=ENV)
    assert proc.returncode in (0, 1), proc.stderr
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    with open(out / "issues.csv", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f, delimiter=";"))
    return summary, rows, out


def counts(rows):
    c = {}
    for r in rows:
        c[r["code"]] = c.get(r["code"], 0) + 1
    return c


@pytest.fixture(scope="module")
def checks_result(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("checks")
    data, wl = tmp / "checks.json", tmp / "warninglist.txt"
    json.dump(gen.bundle(gen.checks()), open(data, "w"))
    wl.write_text("8.8.8.0/24\ngoogle.com\n")
    return run_audit(tmp, data, extra=("--warninglist", str(wl), "--skip-schema"))


def test_each_new_check_fires_exactly_as_expected(checks_result):
    _, rows, _ = checks_result
    found = counts(rows)
    for code, expected in gen.EXPECTED_CHECKS.items():
        assert found.get(code, 0) == expected, f"{code}: expected {expected}, got {found.get(code, 0)}"


def test_priorities_and_severities(checks_result):
    _, rows, _ = checks_result
    for r in rows:
        if r["priority"] == "urgent":
            assert r["severity"] == "warning"
        if r["priority"] == "recommendation":
            assert r["severity"] == "info"


def test_marking_breakdown_sums_to_total(checks_result):
    summary, _, out = checks_result
    m = summary["markings"]
    assert sum(x["objects"] for x in m["breakdown"]) == m["applicable"]
    assert "<svg" in (out / "summary.html").read_text(encoding="utf-8")


def test_basic_dataset(tmp_path):
    data = tmp_path / "basic.json"
    json.dump(gen.bundle(gen.basic()), open(data, "w"))
    summary, rows, _ = run_audit(tmp_path, data)
    found = counts(rows)
    for code, expected in {
        "HASH_FORMAT": 1, "IPV4_INVALID": 1, "STIX_PATTERN": 1, "TIMESTAMP_ORDER": 1,
        "VERSION_CONFLICT": 1, "DUPLICATE_OBJECT": 1, "AUTHOR_MISSING": 1,
        "AUTHOR_UNRESOLVED": 1, "INDICATOR_CONTEXTLESS": 2, "INDICATOR_THIN_CONTEXT": 1,
        "MARKING_MISSING": 3,
        "MARKING_UNRESOLVED": 1, "RELATIONSHIP_DANGLING": 1, "INDICATOR_EXPIRED": 1,
        "FP_RESERVED_DOMAIN": 2, "MARKING_NO_TLP": 1,
    }.items():
        assert found.get(code, 0) == expected, f"{code}: expected {expected}, got {found.get(code, 0)}"
    assert summary["indicators"]["contextless"] == 2
    # the older malware version without marking must not be reported
    assert found["MARKING_MISSING"] == 3


def test_parallel_matches_single_worker(tmp_path):
    data = tmp_path / "basic.json"
    json.dump(gen.bundle(gen.basic()), open(data, "w"))
    _, rows1, _ = run_audit(tmp_path / "a", data)
    out = tmp_path / "b"
    subprocess.run([*CLI, "-i", str(data), "-o", str(out), "-q",
                    "--workers", "2", "--batch-size", "3"], capture_output=True, env=ENV)
    with open(out / "issues.csv", encoding="utf-8-sig", newline="") as f:
        rows2 = list(csv.DictReader(f, delimiter=";"))
    assert counts(rows1) == counts(rows2)


# --------------------------------------------------------------------------
# Warninglists and offline guard
# --------------------------------------------------------------------------

def make_misp_repo(root):
    lists = {
        "public-dns-v4": ("cidr", ["8.8.8.0/24"]),
        "google": ("hostname", ["google.com"]),
        "exact-only": ("string", ["exact.lhnetworks.nl"]),
        "fragments": ("substring", ["/tracking-pixel/"]),
        "patterns": ("regex", [r"^cdn\d+\.lhnetworks\.nl$"]),
        "tor-exit-nodes": ("cidr", ["185.220.101.0/24"]),
        "demo-scanning": ("cidr", ["198.20.69.0/24"]),
    }
    for name, (kind, values) in lists.items():
        d = root / "lists" / name
        d.mkdir(parents=True)
        (d / "list.json").write_text(json.dumps(
            {"name": f"Test list {name}", "type": kind, "list": values}))
    return root


def wl_bundle(patterns):
    ident = gen.author()
    objs = [ident] + [{
        "type": "indicator", "spec_version": "2.1", "id": gen.sid("indicator"),
        "created": gen.ts(-10), "modified": gen.ts(-10), "created_by_ref": ident["id"],
        "object_marking_refs": [gen.TLP1_GREEN], "pattern": p, "pattern_type": "stix",
        "valid_from": gen.ts(-10), "labels": ["x"]} for p in patterns]
    return gen.bundle(objs)


def fp_messages(rows):
    return sorted(r["message"] for r in rows if r["code"] == "FP_WARNINGLIST")


def test_misp_types_and_list_names(tmp_path):
    repo = make_misp_repo(tmp_path / "misp")
    data = tmp_path / "wl.json"
    json.dump(wl_bundle([
        "[ipv4-addr:value = '8.8.8.8']",                          # cidr
        "[domain-name:value = 'mail.google.com']",                # hostname incl. subdomain
        "[domain-name:value = 'exact.lhnetworks.nl']",            # string, exact
        "[domain-name:value = 'sub.exact.lhnetworks.nl']",        # string must NOT match subdomain
        "[url:value = 'https://lhnetworks.nl/tracking-pixel/1']",  # substring on full URL
        "[domain-name:value = 'cdn42.lhnetworks.nl']",            # regex
        "[ipv4-addr:value = '185.220.101.5']",                    # tor list
    ]), open(data, "w"))
    _, rows, _ = run_audit(tmp_path, data, extra=("--warninglist", str(repo / "lists"),
                                                  "--skip-schema"))
    msgs = fp_messages(rows)
    assert len(msgs) == 6, msgs
    assert any("'public-dns-v4'" in m for m in msgs)
    assert any("mail.google.com" in m and "'google'" in m for m in msgs)
    assert any("exact.lhnetworks.nl" in m and "'exact-only'" in m and "sub." not in m for m in msgs)
    assert any("'fragments'" in m for m in msgs)
    assert any("'patterns'" in m for m in msgs)
    assert any("'tor-exit-nodes'" in m for m in msgs)


def test_misp_recommended_selection(tmp_path):
    repo = make_misp_repo(tmp_path / "misp")
    data = tmp_path / "wl.json"
    json.dump(wl_bundle([
        "[ipv4-addr:value = '8.8.8.8']",            # public-dns-v4: recommended
        "[ipv4-addr:value = '198.20.69.10']",       # *-scanning: recommended
        "[ipv4-addr:value = '185.220.101.5']",      # tor-exit-nodes: NOT recommended
        "[domain-name:value = 'mail.google.com']",  # google: recommended
    ]), open(data, "w"))
    summary, rows, _ = run_audit(tmp_path, data, extra=("--misp-warninglists", str(repo),
                                                        "--skip-schema"))
    msgs = fp_messages(rows)
    assert len(msgs) == 3, msgs
    assert not any("185.220.101.5" in m for m in msgs)
    assert len(summary["settings"]["warninglists"]) == 3


def test_network_is_disabled():
    code = (
        "import sys, socket; sys.path.insert(0, %r)\n"
        "from stix_data_quality import offline as s\n"
        "for f in (lambda: socket.create_connection(('192.0.2.1', 80), timeout=1),\n"
        "          lambda: socket.getaddrinfo('example.org', 443),\n"
        "          lambda: socket.socket()):\n"
        "    try:\n"
        "        f(); print('OPEN'); sys.exit(1)\n"
        "    except s.NetworkDisabledError:\n"
        "        pass\n"
        "a, b = socket.socketpair(); a.send(b'x'); assert b.recv(1) == b'x'\n"
        "print('BLOCKED')\n" % str(SRC))
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=ENV)
    assert proc.stdout.strip() == "BLOCKED", proc.stdout + proc.stderr


# --------------------------------------------------------------------------
# Indicator context levels
# --------------------------------------------------------------------------

def context_run(tmp_path, extra=()):
    objs, expected = gen.context_cases()
    data = tmp_path / "context.json"
    json.dump(gen.bundle(objs), open(data, "w"))
    summary, rows, _ = run_audit(tmp_path, data, extra=("--skip-schema", *extra))
    names = {o["id"]: o["name"] for o in objs if o["type"] == "indicator"}
    flagged = {names[r["object_id"]]: r["code"] for r in rows
               if r["code"] in ("INDICATOR_CONTEXTLESS", "INDICATOR_THIN_CONTEXT")}
    return summary, expected, flagged


def test_context_levels(tmp_path):
    summary, expected, flagged = context_run(tmp_path)
    code = {"none": "INDICATOR_CONTEXTLESS", "thin": "INDICATOR_THIN_CONTEXT"}
    for name, level in expected.items():
        assert flagged.get(name) == code.get(level), (name, level, flagged.get(name))
    levels = summary["indicators"]["context_levels"]
    assert levels == {"direct": 1, "via_observable": 1, "sighting": 1, "thin": 2, "none": 4}


def test_context_container_refs_count_as_weak_only(tmp_path):
    _, _, flagged = context_run(tmp_path, extra=("--count-container-refs",))
    assert flagged["report-only"] == "INDICATOR_THIN_CONTEXT"


def test_based_on_observable_accepted_unless_strict(tmp_path):
    objs, _ = gen.context_cases()
    data = tmp_path / "context.json"
    json.dump(gen.bundle(objs), open(data, "w"))
    _, rows, _ = run_audit(tmp_path / "a", data, extra=("--skip-schema",))
    assert counts(rows).get("RELATIONSHIP_TYPE_UNEXPECTED", 0) == 0
    _, rows, _ = run_audit(tmp_path / "b", data, extra=("--skip-schema", "--strict-relationships"))
    assert counts(rows).get("RELATIONSHIP_TYPE_UNEXPECTED", 0) == 4


def test_output_does_not_reveal_paths(tmp_path):
    secret = tmp_path / "home" / "user-zq7x" / "secret-devvm-01"
    (secret / "data").mkdir(parents=True)
    json.dump(gen.bundle(gen.basic()), open(secret / "data" / "stix.json", "w"))
    (secret / "data" / "broken.json").write_text('{"objects": [ {"type":')
    out = secret / "report"
    proc = subprocess.run([*CLI, "-i", str(secret / "data"),
                           "-o", str(out), "--workers", "1", "--skip-schema", "--keep-db",
                           "--allow-partial"],  # broken.json is damaged part-way
                          capture_output=True, text=True, cwd=secret, env=ENV)
    assert proc.returncode == 2 and "broken.json" in proc.stderr
    texts = [proc.stdout, proc.stderr] + [(out / f).read_text(encoding="utf-8-sig")
                                         for f in ("summary.html", "summary.json", "issues.csv")]
    for text in texts:
        assert "secret-devvm-01" not in text and "user-zq7x" not in text
    missing = subprocess.run([*CLI, "-i", str(secret / "data"),
                              "-o", str(out), "--warninglist", str(secret / "nope.txt")],
                             capture_output=True, text=True, env=ENV)
    assert missing.returncode != 0
    assert "Traceback" not in missing.stderr and "secret-devvm-01" not in missing.stderr
    assert "nope.txt" in missing.stderr


# --------------------------------------------------------------------------
# Overlap, duplicates and multihash
# --------------------------------------------------------------------------

NEW_OVERLAP_CODES = {"INDICATOR_DUPLICATE", "VALUE_MULTIPLE_SOURCES", "SCO_DUPLICATE",
                     "SCO_ID_NOT_DETERMINISTIC", "HASH_COVERED_BY_MULTIHASH",
                     "HASH_PAIRING_CONFLICT"}


def test_overlap_and_hash_checks_hit_only_the_right_objects(tmp_path):
    objs, expected = gen.overlap_cases()
    data = tmp_path / "overlap.json"
    json.dump(gen.bundle(objs), open(data, "w"))
    summary, rows, _ = run_audit(tmp_path, data, extra=("--skip-schema",))
    case = {o["id"]: o.get("x_case") for o in objs}
    found = {}
    for r in rows:
        if r["code"] in NEW_OVERLAP_CODES:
            found.setdefault(case.get(r["object_id"]), set()).add(r["code"])
    assert found == expected
    covered = [r["message"] for r in rows if r["code"] == "HASH_COVERED_BY_MULTIHASH"]
    assert "valid_from/valid_until" in covered[0] and "do not just delete" in covered[0]
    sev = {r["code"]: (r["severity"], r["priority"]) for r in rows}
    assert sev["INDICATOR_DUPLICATE"] == ("warning", "urgent")
    assert sev["SCO_DUPLICATE"] == ("warning", "urgent")
    assert sev["HASH_PAIRING_CONFLICT"] == ("warning", "urgent")
    assert sev["HASH_COVERED_BY_MULTIHASH"] == ("info", "recommendation")
    assert sev["VALUE_MULTIPLE_SOURCES"][0] == "info"
    assert sev["SCO_ID_NOT_DETERMINISTIC"][0] == "warning"
    o = summary["overlap"]
    assert o["values_with_multiple_sources"] == 2 and o["hashes_covered_by_multihash"] == 1
    assert summary["quality_scores_pct"]["uniqueness"] is not None


def test_value_normalisation():
    from stix_data_quality.overlap import indicator_hashes, indicator_value_key
    from stix_data_quality.patterns import analyze_pattern

    def key(pattern):
        _, info = analyze_pattern(pattern)
        return indicator_value_key({"pattern": pattern, "pattern_type": "stix"}, info)[0]

    assert key("[ipv6-addr:value = '2001:DB8:0:0::1']") == key("[ipv6-addr:value='2001:db8::1']")
    assert key("[domain-name:value = 'A.Example.ORG.']") == key("[domain-name:value = 'a.example.org']")
    assert key("[file:hashes.SHA256 = 'AB']") == key("[file:hashes.'SHA-256' = 'ab']")
    assert key("[ipv4-addr:value = '1.2.3.4'] OR [domain-name:value = 'x.org']") == \
        key("[ipv4-addr:value='1.2.3.4']  OR  [domain-name:value='x.org']")
    # complex patterns are not normalised beyond whitespace
    assert key("[ipv4-addr:value = '1.2.3.4'] OR [domain-name:value = 'X.org']") != \
        key("[ipv4-addr:value = '1.2.3.4'] OR [domain-name:value = 'x.org']")
    assert key("[ipv4-addr:value = '1.2.3.4']") != key("[ipv4-addr:value = '1.2.3.5']")
    # multihash detection
    _, info = analyze_pattern("[file:hashes.MD5 = 'aa' OR file:hashes.'SHA-256' = 'bb']")
    assert indicator_hashes(info) == [("MD5", "aa"), ("SHA-256", "bb")]
    _, info = analyze_pattern("[file:hashes.MD5 = 'aa' AND file:hashes.'SHA-256' = 'bb']")
    assert indicator_hashes(info) is None
    _, info = analyze_pattern("[file:hashes.MD5 = 'aa'] WITHIN 5 SECONDS")
    assert indicator_hashes(info) is None


def test_deterministic_sco_ids_match_spec_examples():
    from stix_data_quality.overlap import expected_sco_id
    # computed independently in the test generator (same STIX 2.1 section 2.9 rule)
    for kind, props in (("ipv4-addr", {"value": "8.8.8.8"}),
                        ("domain-name", {"value": "lhnetworks.nl"}),
                        ("url", {"value": "https://lhnetworks.nl/ä"})):
        expected = gen.det_id(kind, props)
        assert expected_sco_id({"type": kind, **props})[0] == expected
    # file: MD5 is preferred over SHA-256 for the ID
    file_obj = {"type": "file", "hashes": {"SHA-256": "a" * 64, "MD5": "b" * 32}}
    assert expected_sco_id(file_obj)[0] == gen.det_id("file", {"hashes": {"MD5": "b" * 32}})


# --------------------------------------------------------------------------
# Consistency and completeness
# --------------------------------------------------------------------------

def test_consistency_checks_hit_only_the_right_objects(tmp_path):
    objs, expected, groups = gen.consistency_cases()
    data, tlds = tmp_path / "consistency.json", tmp_path / "tlds.txt"
    json.dump(gen.bundle(objs), open(data, "w"))
    tlds.write_text("NL\nCOM\nORG\n")
    summary, rows, _ = run_audit(tmp_path, data, extra=("--skip-schema", "--tld-list", str(tlds)))
    codes = set().union(*expected.values()) | set(groups)
    case = {o["id"]: o.get("x_case") for o in objs}
    found, group_found = {}, {}
    for r in rows:
        if r["code"] in codes:
            if r["object_id"]:
                found.setdefault(case.get(r["object_id"]), set()).add(r["code"])
            else:
                group_found[r["code"]] = group_found.get(r["code"], 0) + 1
    assert found == expected
    assert group_found == groups
    dup_ids = {case[r["object_id"]] for r in rows
               if r["code"] == "DUPLICATE_ENTITY_NAME" and r["object_type"] == "identity"}
    assert dup_ids == {"identity-dup-1", "identity-dup-2"}
    hint = [r["message"] for r in rows if r["code"] == "LOCATION_COUNTRY_INVALID"][0]
    assert "use 'GB'" in hint
    assert summary["consistency"]["completeness_by_type"]


def test_location_must_rules_only_without_schema(tmp_path):
    loc = {"type": "location", "spec_version": "2.1", "id": gen.sid("location"),
           "created": gen.ts(-1), "modified": gen.ts(-1), "latitude": 95.0}
    data = tmp_path / "loc.json"
    json.dump(gen.bundle([loc]), open(data, "w"))
    _, rows, _ = run_audit(tmp_path / "a", data, extra=("--skip-schema",))
    assert counts(rows).get("LOCATION_COORDINATES_INVALID", 0) >= 1
    _, rows, _ = run_audit(tmp_path / "b", data)
    assert counts(rows).get("LOCATION_COORDINATES_INVALID", 0) == 0  # schema reports it
    assert counts(rows).get("STIX_SCHEMA", 0) >= 1


def test_tlp_version_mix(tmp_path):
    white1 = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"  # TLP:WHITE (1.0)
    amber1 = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"  # TLP:AMBER (1.0)
    green2 = "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb"  # TLP:GREEN (2.0)
    ident = gen.author()

    def ip(value, mark):
        return {"type": "ipv4-addr", "spec_version": "2.1", "id": gen.det_id("ipv4-addr", {"value": value}),
                "value": value, "object_marking_refs": [mark]}

    mixed = [ident, ip("45.7.0.1", white1), ip("45.7.0.2", amber1), ip("45.7.0.3", green2)]
    data = tmp_path / "mixed.json"
    json.dump(gen.bundle(mixed), open(data, "w"))
    summary, rows, out = run_audit(tmp_path / "a", data, extra=("--skip-schema",))
    msgs = {r["object_id"]: r["message"] for r in rows if r["code"] == "MARKING_TLP_VERSION_MIX"}
    assert set(msgs) == {mixed[1]["id"], mixed[2]["id"]}
    assert "TLP:CLEAR" in msgs[mixed[1]["id"]]
    assert "AMBER+STRICT" in msgs[mixed[2]["id"]]
    assert summary["markings"]["tlp_versions"]["objects_tlp_2_0"] == 1

    only10 = [ident, ip("45.7.0.1", white1), ip("45.7.0.2", amber1)]
    json.dump(gen.bundle(only10), open(data, "w"))
    summary, rows, out = run_audit(tmp_path / "b", data, extra=("--skip-schema",))
    assert counts(rows).get("MARKING_TLP_VERSION_MIX", 0) == 0
    assert "Only TLP 1.0 is used" in (out / "summary.html").read_text(encoding="utf-8")


def test_quality_per_source(tmp_path):
    good, bad = gen.author(), gen.author()
    bad["name"] = "Noisy Feed (fictional)"
    green = gen.TLP1_GREEN

    def obj(kind, who, marked=True, **kw):
        d = {"type": kind, "spec_version": "2.1", "id": gen.sid(kind), "created": gen.ts(-5),
             "modified": gen.ts(-5), "created_by_ref": who["id"], **kw}
        if marked:
            d["object_marking_refs"] = [green]
        return d

    mal = obj("malware", good, name="Emotet", is_family=True, malware_types=["trojan"],
              description="Banking trojan family")
    ind_good = obj("indicator", good, pattern="[ipv4-addr:value = '45.8.0.1']",
                   pattern_type="stix", valid_from=gen.ts(-5))
    rel = obj("relationship", good, relationship_type="indicates", source_ref=ind_good["id"],
              target_ref=mal["id"])
    ind_bad = [obj("indicator", bad, marked=False, pattern=f"[ipv4-addr:value = '10.0.0.{k}']",
                   pattern_type="stix", valid_from=gen.ts(-5)) for k in range(1, 4)]
    data = tmp_path / "sources.json"
    json.dump(gen.bundle([good, bad, mal, ind_good, rel, *ind_bad]), open(data, "w"))
    summary, _, out = run_audit(tmp_path, data, extra=("--skip-schema",))
    src = {x["source"]: x for x in summary["sources"]}
    g, b = src["LH Networks B.V."], src["Noisy Feed (fictional)"]
    assert g["objects"] == 3 and b["objects"] == 3
    assert g["scores_pct"]["threat_context"] == 100.0 and b["scores_pct"]["threat_context"] == 0.0
    assert b["scores_pct"]["marking"] == 0.0 and b["urgent_findings"] > 0
    assert g["score_pct"] > b["score_pct"]
    assert "Quality per source" in (out / "summary.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("schema", [False, True])
def test_validity_periods_and_strict_consumer_refusals(tmp_path, schema):
    objs, expected = gen.timeline_cases()
    data = tmp_path / "timeline.json"
    json.dump(gen.bundle(objs), open(data, "w"))
    summary, rows, _ = run_audit(tmp_path, data, extra=() if schema else ("--skip-schema",))
    codes = set().union(*expected.values())
    case = {o["id"]: o.get("x_case") for o in objs}
    found = {}
    for r in rows:
        if r["code"] in codes:
            found.setdefault(case.get(r["object_id"]), set()).add(r["code"])
    assert found == expected
    equal = [r["message"] for r in rows if case.get(r["object_id"]) == "rel-stop-equals-start"
             and r["code"] == "TIMESTAMP_ORDER"]
    assert "must be later than" in equal[0]
    region = [r["message"] for r in rows if case.get(r["object_id"]) == "loc-asia-city"
              and r["code"] == "LOCATION_WRONG_FIELD"]
    assert '"region": "asia"' in region[0]
    assert summary["totals"]["objects_refused_by_strict_consumers"] == 14
    assert summary["totals"]["objects_referencing_refused_objects"] == 1


def test_validator_interplay(tmp_path):
    """Crashing validator checks fall back to MUST rules; no validator check is
    switched off by accident; duplicated validator warnings are filtered."""
    objs, expected = gen.validator_cases()
    data = tmp_path / "validator.json"
    json.dump(gen.bundle(objs), open(data, "w"))
    summary, rows, _ = run_audit(tmp_path, data)
    case = {o["id"]: o.get("x_case") for o in objs}
    found = {}
    for r in rows:
        if r["object_id"] in case and case[r["object_id"]] in expected:
            found.setdefault(case[r["object_id"]], set()).add(r["code"])
    for c, codes in expected.items():
        assert codes <= found.get(c, set()), (c, found.get(c))
    assert not any(r["code"] == "SCHEMA_VALIDATOR_EXCEPTION" for r in rows)
    bp = {}
    for r in rows:
        if r["code"] == "STIX_BEST_PRACTICE":
            bp.setdefault(case.get(r["object_id"]), []).append(r["message"])
    # vocabulary check 227 stays active (it is skipped when any validator check is disabled)
    assert any("{227}" in m for m in bp["infra-vocab"])
    # duplicates of this tool's own checks are not reported twice
    assert not any("Location `country`" in m for m in bp.get("country-xx", []))
    assert not any("kill_chain_name 'MITRE ATT&CK'" in m for m in bp.get("kill-chain-variant", []))
    assert not any("{103}" in m for m in bp.get("sco-uuid4", []))
    schema = [r["message"] for r in rows if case.get(r["object_id"]) == "country-int"
              and r["code"] == "STIX_SCHEMA"]
    assert any("country" in m for m in schema)



# --------------------------------------------------------------------------
# stix-dq compare
# --------------------------------------------------------------------------

def run_compare(tmp_path, a, b, extra=(), out_name="cmp"):
    out = tmp_path / out_name
    cmd = [*CLI, "compare", str(a), str(b), "-o", str(out), "-q", *extra]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=ENV)
    assert proc.returncode in (0, 1), proc.stderr
    summary = json.loads((out / "compare-summary.json").read_text(encoding="utf-8"))
    return proc, summary, out


def details(out, name="compare-details.csv"):
    path = out / name
    if name.endswith(".jsonl"):
        return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f, delimiter=";"))


@pytest.fixture(scope="module")
def compare_pair(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("compare")
    objs_a, objs_b, expected = gen.compare_cases()
    a, b = tmp / "a.json", tmp / "b.json"
    json.dump(gen.bundle(objs_a), open(a, "w"))
    json.dump(gen.bundle(objs_b), open(b, "w"))
    return tmp, a, b, expected


def test_compare_status_of_every_object(compare_pair):
    tmp, a, b, expected = compare_pair
    proc, summary, out = run_compare(tmp, a, b)
    assert proc.returncode == 0
    rows = details(out)
    by_id = {(r["id_a"] or r["id_b"]): r for r in rows}
    for oid, (status, extra) in expected.items():
        r = by_id[oid]
        assert r["status"] == status, (oid, r["status"], status)
        if status == "different":
            newer, prop = extra
            assert r["newer"] == newer and r["differing_properties"] == prop, r
        if status in ("matched_on_content", "ambiguous"):
            assert r["key_kind"] == extra and r["layer"] == "3" and r["id_b"] != oid, r
    amb = next(r for r in rows if r["status"] == "ambiguous")
    assert amb["candidates_in_b"] == "2" and amb["other_candidate_ids_b"].startswith("domain-name--")
    # every unique object of A appears exactly once; B objects not matched appear as only_in_b
    t = summary["totals"]
    assert sum(1 for r in rows if r["id_a"]) == t["objects_a"] == 20
    assert t["objects_b"] == 20
    assert (t["identical"], t["different"], t["matched_on_content"], t["ambiguous"],
            t["only_in_a"], t["only_in_b"]) == (5, 4, 5, 1, 5, 4)
    assert t["in_both"] == 15 and t["coverage_of_a_in_b_pct"] == 75.0
    assert t["only_in_a_expired_indicators"] == 1 and t["only_in_a_revoked"] == 1
    d = summary["same_id_different_content"]
    assert (d["b_newer"], d["a_newer"], d["same_modified"]) == (1, 2, 1)
    assert summary["content_key_matches"] == {"sco_value": 3, "pattern": 1, "type_name": 1}
    per_type = {x["type"]: x for x in summary["per_type"]}
    assert per_type["relationship"]["identical"] == 1 and per_type["relationship"]["only_in_a"] == 1
    assert sum(x["total"] for x in summary["per_type"]) == len(rows)


def test_compare_html_is_offline_and_has_all_sections(compare_pair):
    tmp, a, b, _ = compare_pair
    _, summary, out = run_compare(tmp, a, b, extra=("--name-a", "Source <1>"))
    page = (out / "compare.html").read_text(encoding="utf-8")
    for part in ("Executive summary", "<svg", "Overlap per object type", "How objects were matched",
                 "Quality side by side", "Examples per finding", "compare-details.csv"):
        assert part in page, part
    assert "Source &lt;1&gt;" in page and "Source <1>" not in page  # escaped
    assert "<script" not in page and "http://" not in page.replace("http://bad.example/x", "") \
        .replace("http://only-b.example/", "")
    assert "https://" not in page
    # one example per finding, not one row per object
    assert page.count("<code class='id'>") <= 2 * len(summary["examples"])
    assert "Not available: run" in page  # no summaries given


def test_compare_identical_datasets_and_exit_codes(compare_pair):
    tmp, a, b, _ = compare_pair
    proc, summary, out = run_compare(tmp, a, a, extra=("--fail-if-missing",), out_name="same")
    t = summary["totals"]
    assert proc.returncode == 0
    assert t["identical"] == t["objects_a"] == t["objects_b"] and t["coverage_of_a_in_b_pct"] == 100.0
    assert t["only_in_a"] == t["only_in_b"] == t["different"] == t["matched_on_content"] == 0
    proc, *_ = run_compare(tmp, a, b, extra=("--fail-if-missing",), out_name="fail")
    assert proc.returncode == 1


def test_compare_with_quality_summaries_and_jsonl(compare_pair):
    tmp, a, b, _ = compare_pair
    sa, *_ = run_audit(tmp / "ra", a, extra=("--skip-schema",))
    sb, *_ = run_audit(tmp / "rb", b)
    _, summary, out = run_compare(tmp, a, b, out_name="q", extra=(
        "--summary-a", str(tmp / "ra" / "report" / "summary.json"),
        "--summary-b", str(tmp / "rb" / "report" / "summary.json"),
        "--details", "details.jsonl"))
    q = summary["quality"]
    assert q["a"]["overall_quality_pct"] == sa["overall_quality_pct"]
    assert q["b"]["key_figures"]["errors"] == sb["totals"]["errors"]
    # the runs differ in schema validation: that must be flagged
    assert {"setting": "schema_validation", "a": False, "b": True} in summary["quality_settings_differ"]
    page = (out / "compare.html").read_text(encoding="utf-8")
    assert "not fully comparable" in page and "Overall quality score" in page
    rows = details(out, "details.jsonl")
    assert len(rows) == summary["details_written"] and rows[0]["status"] == "identical"


def test_compare_output_does_not_reveal_paths(compare_pair):
    tmp, a, b, _ = compare_pair
    proc, summary, out = run_compare(tmp, a, b, out_name="opsec")
    for text in (proc.stdout, proc.stderr, (out / "compare.html").read_text(encoding="utf-8"),
                 json.dumps(summary)):
        assert str(tmp) not in text
    proc = subprocess.run([*CLI, "compare", str(tmp / "missing.json"), str(b), "-o",
                           str(tmp / "x"), "-q"], capture_output=True, text=True, env=ENV)
    assert proc.returncode != 0 and "missing.json" in proc.stderr and str(tmp) not in proc.stderr


def test_compare_content_keys():
    from stix_data_quality.compare import canonical, content_keys

    def keys(obj):
        return [k for _, k, _ in content_keys(obj)]

    assert keys({"type": "ipv4-addr", "value": "198.51.100.7/32"}) == \
        keys({"type": "ipv4-addr", "value": "198.51.100.7"})
    assert keys({"type": "domain-name", "value": "A.Example."}) == \
        keys({"type": "domain-name", "value": "a.example"})
    assert keys({"type": "ipv4-addr", "value": "198.51.100.7"}) != \
        keys({"type": "ipv4-addr", "value": "198.51.100.8"})
    # one key per cryptographic file hash, so MD5-only matches MD5+SHA-256
    f1 = keys({"type": "file", "hashes": {"MD5": "AA" * 16}})
    f2 = keys({"type": "file", "hashes": {"MD5": "aa" * 16, "SHA-256": "bb" * 32}})
    assert set(f1) < set(f2)
    assert keys({"type": "file", "hashes": {"SSDEEP": "3:a:b"}, "name": "x"})  # det-ID fallback
    ind = {"type": "indicator", "pattern_type": "stix"}
    assert keys({**ind, "pattern": "[domain-name:value = 'X.example']"}) == \
        keys({**ind, "pattern": "[domain-name:value='x.example']"})
    assert keys({"type": "malware", "name": "Example  RAT"}) == keys({"type": "malware", "name": "example rat"})
    assert keys({"type": "malware", "name": "X"}) != keys({"type": "tool", "name": "X"})
    assert keys({"type": "relationship", "source_ref": "a", "target_ref": "b"}) == []
    assert keys({"type": "sighting", "sighting_of_ref": "a"}) == []
    assert keys({"type": "note", "content": "no name"}) == []
    # label order and property order do not change the fingerprint
    assert canonical({"id": "x", "labels": ["b", "a"]}) == canonical({"labels": ["a", "b"], "id": "x"})
    assert canonical({"id": "x", "labels": ["a"]}) != canonical({"id": "x", "labels": ["a", "b"]})


def test_audit_cli_unchanged_by_compare_dispatch(tmp_path):
    proc = subprocess.run([*CLI, "--help"], capture_output=True, text=True, env=ENV)
    assert proc.returncode == 0 and "stix-dq compare" in proc.stdout and "--input" in proc.stdout
    proc = subprocess.run([*CLI, "compare", "--help"], capture_output=True, text=True, env=ENV)
    assert proc.returncode == 0 and "--summary-a" in proc.stdout


# --------------------------------------------------------------------------
# Input format pre-check
# --------------------------------------------------------------------------

GOOD_BUNDLE = {"type": "bundle", "id": "bundle--6c6a1f5e-2d3b-4f5a-9b7c-1d2e3f4a5b6c"}
BAD_INPUTS = {
    "empty.json": (b"", "the file is empty"),
    "text.json": (b"hello, not json\n", "not valid JSON"),
    "broken.json": (b'{"type": "bundle", "objects": [', "not valid JSON"),
    "array.json": (b'[{"type": "indicator"}]', "a JSON array"),
    "number.json": (b"42", "a single JSON value"),
    "single.json": (b'{"type": "indicator", "id": "indicator--1"}', "a single STIX object"),
    "other.json": (b'{"name": "a config file"}', "no 'objects' list"),
    "notlist.json": (b'{"objects": {"type": "x"}}', "'objects' is not a list"),
    "ints.json": (b'{"objects": [1, 2]}', "does not contain JSON objects"),
    "notype.json": (b'{"objects": [{"id": "x--1"}]}', "has no 'type'"),
    "badgz.json.gz": (b"\x1f\x8bnot really gzip", "gzip"),
}


def write_inputs(tmp_path):
    import gzip as gz
    for name, (data, _) in BAD_INPUTS.items():
        (tmp_path / name).write_bytes(data)
    (tmp_path / "textgz.json.gz").write_bytes(gz.compress(b"no json here"))
    good = gen.bundle(gen.basic())
    (tmp_path / "good.json").write_text(json.dumps(good))
    (tmp_path / "good.json.gz").write_bytes(gz.compress(json.dumps(good).encode()))
    (tmp_path / "emptybundle.json").write_text(json.dumps({**GOOD_BUNDLE, "objects": []}))
    (tmp_path / "emptyenvelope.json").write_text(json.dumps({"more": False}))


@pytest.mark.parametrize("name", [*BAD_INPUTS, "textgz.json.gz"])
def test_input_format_errors_stop_with_a_clear_message(tmp_path, name):
    write_inputs(tmp_path)
    reason = BAD_INPUTS.get(name, (None, "not valid JSON"))[1]
    out = tmp_path / "out"
    proc = subprocess.run([*CLI, "-i", str(tmp_path / name), "-o", str(out), "-q", "--workers", "1"],
                          capture_output=True, text=True, env=ENV)
    assert proc.returncode == 2, proc.stderr
    assert "incorrect file format" in proc.stderr and f"{name}: " in proc.stderr
    assert reason in proc.stderr, proc.stderr
    assert str(tmp_path) not in proc.stderr and "Traceback" not in proc.stderr
    assert not (out / "summary.json").exists()


def test_input_format_valid_inputs_and_empty_bundles(tmp_path):
    from stix_data_quality.inputs import check_input_format
    write_inputs(tmp_path)
    for name in ("good.json", "good.json.gz"):
        assert check_input_format(tmp_path / name) == (None, None), name
    for name in ("emptybundle.json", "emptyenvelope.json"):
        error, warning = check_input_format(tmp_path / name)
        assert error is None and "contains no objects" in warning
    # streaming: only the start is read, so damage after the first object is not seen here
    # (the full run still reports it as INPUT_ERROR)
    start = json.dumps({**GOOD_BUNDLE, "objects": [{"type": "indicator", "id": "indicator--1"}]})
    (tmp_path / "tail.json").write_text(start[:-2] + ", {broken")
    assert check_input_format(tmp_path / "tail.json") == (None, None)

    def run(*inputs):
        return subprocess.run([*CLI, "-i", *map(str, inputs), "-o", str(tmp_path / "o"), "-q",
                               "--workers", "1"], capture_output=True, text=True, env=ENV)

    # an empty bundle next to a good one: warning, the run goes on
    proc = run(tmp_path / "good.json", tmp_path / "emptybundle.json")
    assert proc.returncode in (0, 1) and "Warning: emptybundle.json" in proc.stderr
    # only empty bundles: error, nothing to audit
    proc = run(tmp_path / "emptybundle.json", tmp_path / "emptyenvelope.json")
    assert proc.returncode == 2 and "no STIX objects found" in proc.stderr
    # one bad file among good ones: every bad file is listed, nothing runs
    proc = run(tmp_path / "good.json", tmp_path / "text.json", tmp_path / "array.json")
    assert proc.returncode == 2 and "text.json: not valid JSON" in proc.stderr \
        and "array.json: a JSON array" in proc.stderr and "good.json" not in proc.stderr


def test_input_format_directories_skip_stray_json(tmp_path):
    d = tmp_path / "downloads"
    d.mkdir()
    json.dump(gen.bundle(gen.basic()), open(d / "export.json", "w"))
    (d / "manifest.json").write_text('{"name": "not stix"}')
    proc = subprocess.run([*CLI, "-i", str(d), "-o", str(tmp_path / "o"), "-q", "--workers", "1"],
                          capture_output=True, text=True, env=ENV)
    assert proc.returncode in (0, 1) and "Warning: skipped manifest.json" in proc.stderr
    summary = json.loads((tmp_path / "o" / "summary.json").read_text(encoding="utf-8"))
    assert summary["inputs"] == ["export.json"]
    (d / "export.json").unlink()
    proc = subprocess.run([*CLI, "-i", str(d), "-o", str(tmp_path / "o2"), "-q"],
                          capture_output=True, text=True, env=ENV)
    assert proc.returncode == 2 and "no STIX bundle or TAXII envelope found" in proc.stderr


def test_compare_checks_both_inputs_first(tmp_path):
    write_inputs(tmp_path)
    good, bad = tmp_path / "good.json", tmp_path / "array.json"
    proc = subprocess.run([*CLI, "compare", str(good), str(bad), "-o", str(tmp_path / "c"), "-q"],
                          capture_output=True, text=True, env=ENV)
    assert proc.returncode == 2 and "dataset B" in proc.stderr and "array.json: a JSON array" in proc.stderr
    assert not (tmp_path / "c" / "compare-summary.json").exists()
    # an empty side is allowed (warning): everything of A is then missing in B
    proc, summary, _ = run_compare(tmp_path, good, tmp_path / "emptybundle.json")
    assert "B: Warning: emptybundle.json" in proc.stderr
    assert summary["totals"]["objects_b"] == 0 and summary["totals"]["only_in_a"] == summary["totals"]["objects_a"]


def test_missing_option_paths_give_a_clean_error(tmp_path):
    data = tmp_path / "basic.json"
    json.dump(gen.bundle(gen.basic()), open(data, "w"))

    def run(*opts, cwd=None):
        return subprocess.run([*CLI, "-i", str(data), "-o", str(tmp_path / "o"), "-q",
                               "--workers", "1", *opts], capture_output=True, text=True,
                              env=ENV, cwd=cwd)

    # relative path that does not exist in the current directory
    proc = run("--misp-warninglists", "./misp-warninglists", cwd=tmp_path)
    assert proc.returncode == 2 and "Traceback" not in proc.stderr
    assert "--misp-warninglists: directory not found: misp-warninglists" in proc.stderr
    assert "relative path" in proc.stderr and str(tmp_path) not in proc.stderr
    assert not (tmp_path / "o" / "summary.json").exists()
    # a directory that is not a misp-warninglists checkout
    (tmp_path / "empty-dir").mkdir()
    proc = run("--misp-warninglists", str(tmp_path / "empty-dir"))
    assert proc.returncode == 2 and "not a misp-warninglists checkout" in proc.stderr
    # several problems are listed together
    proc = run("--warninglist", "nope.txt", "--tld-list", "nope2.txt", "--workdir", "nodir",
               cwd=tmp_path)
    assert proc.returncode == 2 and all(x in proc.stderr for x in (
        "--warninglist: not found: nope.txt", "--tld-list: file not found: nope2.txt",
        "--workdir: directory not found: nodir"))
    # the same relative path works when it exists (positive case)
    make_misp_repo(tmp_path / "misp-warninglists")
    proc = run("--misp-warninglists", "./misp-warninglists", cwd=tmp_path)
    assert proc.returncode in (0, 1), proc.stderr
    summary = json.loads((tmp_path / "o" / "summary.json").read_text(encoding="utf-8"))
    assert summary["settings"]["warninglists"]


# --------------------------------------------------------------------------
# Damage part-way through a file, concatenated bundles
# --------------------------------------------------------------------------

def split_bundles(tmp_path):
    objs = gen.basic()
    first = [o for o in objs if o["type"] in ("identity", "marking-definition")]
    rest = [o for o in objs if o not in first]
    b1, b2 = json.dumps(gen.bundle(first), indent=1), json.dumps(gen.bundle(rest), indent=1)
    single = tmp_path / "single.json"
    single.write_text(json.dumps(gen.bundle(objs), indent=1))
    comma = tmp_path / "merged.json"
    comma.write_text(b1 + "\n,\n" + b2)
    concat = tmp_path / "concat.json"
    concat.write_text(b1 + "\n" + b2 + "\n")
    return single, comma, concat, b1.count("\n") + 2, len(first)


def run_cli(*args, cwd=None):
    return subprocess.run([*CLI, *map(str, args)], capture_output=True, text=True, env=ENV, cwd=cwd)


def test_comma_separated_bundles_stop_with_position_and_hint(tmp_path):
    import gzip as gz
    _, comma, _, comma_line, _ = split_bundles(tmp_path)
    (tmp_path / "merged.json.gz").write_bytes(gz.compress(comma.read_bytes()))
    for name in ("merged.json", "merged.json.gz"):
        out = tmp_path / f"o-{name}"
        proc = run_cli("-i", tmp_path / name, "-o", out, "-q", "--workers", "1")
        assert proc.returncode == 2, proc.stderr
        assert f"{name}: not valid JSON: unexpected ',' at line {comma_line}, column 1" in proc.stderr
        assert "separated by a comma" in proc.stderr and "--allow-partial" in proc.stderr
        # OPSEC: no file content (yajl puts a snippet of the file in its message) and no paths
        for leak in ("PAP:AMBER", "bundle--", "right here", str(tmp_path)):
            assert leak not in proc.stderr, leak
        assert not (out / "summary.json").exists()


def test_whitespace_separated_bundles_are_read_completely(tmp_path):
    single, _, concat, _, _ = split_bundles(tmp_path)
    s1, rows1, _ = run_audit(tmp_path / "a", single)
    s2, rows2, _ = run_audit(tmp_path / "b", concat)
    assert s2["totals"]["unique_objects"] == s1["totals"]["unique_objects"] > 5
    assert not [r for r in rows2 if r["code"] == "INPUT_ERROR"]


def test_truncated_file_and_allow_partial(tmp_path):
    single, _, _, _, _ = split_bundles(tmp_path)
    text = single.read_text()
    trunc = tmp_path / "download.json"
    trunc.write_text(text[: len(text) * 2 // 3])
    proc = run_cli("-i", trunc, "-o", tmp_path / "o", "-q", "--workers", "1")
    assert proc.returncode == 2 and "download.json: the file ends in the middle" in proc.stderr
    assert not (tmp_path / "o" / "summary.json").exists()
    # --allow-partial: report with the objects read before the damage, marked incomplete
    proc = run_cli("-i", trunc, "-o", tmp_path / "p", "-q", "--workers", "1", "--allow-partial")
    assert proc.returncode == 2 and "INCOMPLETE" in proc.stderr
    summary = json.loads((tmp_path / "p" / "summary.json").read_text(encoding="utf-8"))
    assert summary["incomplete_inputs"] and summary["totals"]["unique_objects"] > 0
    assert "INCOMPLETE:" in (tmp_path / "p" / "summary.html").read_text(encoding="utf-8")


def test_damaged_value_is_located_exactly(tmp_path):
    from stix_data_quality.inputs import iter_batches
    bad = tmp_path / "bad.json"
    bad.write_text('{"type": "bundle", "objects": [\n {"type": "x-a", "id": "x-a--1"},\n'
                   ' {"type": "x-b", "id": "x-b--2" "name": "secret value"}\n]}')
    issues = []
    objects = sum(len(b) for _, b in iter_batches([bad], ["bad.json"], 500, issues))
    msg = next(i[7] for i in issues if i[1] == "INPUT_ERROR")
    assert objects == 1  # the object before the damage is kept
    assert "unexpected value at line 3, column 33" in msg and "secret" not in msg


def test_compare_stops_on_damaged_input(tmp_path):
    single, comma, concat, _, _ = split_bundles(tmp_path)
    proc = run_cli("compare", single, comma, "-o", tmp_path / "c", "-q")
    assert proc.returncode == 2 and "B: Cannot (fully) process merged.json" in proc.stderr
    assert not (tmp_path / "c" / "compare-summary.json").exists()
    proc = run_cli("compare", single, comma, "-o", tmp_path / "c2", "-q", "--allow-partial")
    assert proc.returncode == 2
    assert "INCOMPLETE:" in (tmp_path / "c2" / "compare.html").read_text(encoding="utf-8")
    # whitespace-separated bundles compare as identical to the single bundle
    _, summary, _ = run_compare(tmp_path, single, concat, out_name="c3")
    assert summary["totals"]["identical"] == summary["totals"]["objects_a"] == summary["totals"]["objects_b"]


def test_compare_summary_options_are_checked_first(compare_pair, tmp_path):
    _, a, b, _ = compare_pair

    def run(*opts, cwd=None):
        return run_cli("compare", a, b, "-o", tmp_path / "c", "-q", *opts, cwd=cwd)

    proc = run("--summary-a", "reports/summary-example.json", cwd=tmp_path)
    assert proc.returncode == 2 and "Traceback" not in proc.stderr
    assert "--summary-a: file not found: summary-example.json" in proc.stderr
    assert "earlier audit run" in proc.stderr and str(tmp_path) not in proc.stderr
    assert not (tmp_path / "c" / "compare-summary.json").exists()
    (tmp_path / "notjson.json").write_text("nope")
    proc = run("--summary-a", tmp_path / "notjson.json")
    assert proc.returncode == 2 and "notjson.json is not valid JSON" in proc.stderr
    (tmp_path / "other.json").write_text('{"name": "x"}')
    proc = run("--summary-b", tmp_path / "other.json")
    assert proc.returncode == 2 and "--summary-b: other.json is not a stix-dq summary.json" in proc.stderr
    # a compare-summary.json is refused with its own message
    _, _, out = run_compare(tmp_path, a, b, out_name="first")
    proc = run("--summary-a", out / "compare-summary.json", "--summary-b", out / "compare-summary.json")
    assert proc.returncode == 2 and "is the output of stix-dq compare" in proc.stderr
    # only one summary: warning, the comparison still runs without the quality section
    run_audit(tmp_path / "ra", a, extra=("--skip-schema",))
    proc = run("--summary-a", tmp_path / "ra" / "report" / "summary.json")
    assert proc.returncode == 0 and "only one of --summary-a/--summary-b" in proc.stderr
    proc = run_cli("compare", "--help")
    assert "earlier audit run" in proc.stdout and "does not create it" in proc.stdout


# --------------------------------------------------------------------------
# Language check (optional py3langid, offline)
# --------------------------------------------------------------------------

needs_langid = pytest.mark.skipif(
    __import__("importlib").util.find_spec("py3langid") is None,
    reason="py3langid not installed (pip install '.[lang]')")


@needs_langid
@pytest.mark.parametrize("workers", ["1", "2"])
def test_language_findings_hit_only_the_right_objects(tmp_path, workers):
    objs, expected = gen.language_cases()
    data = tmp_path / "lang.json"
    data.write_text(json.dumps(gen.bundle(objs), ensure_ascii=False), encoding="utf-8")
    summary, rows, out = run_audit(tmp_path, data, extra=("--skip-schema", "--workers", workers))
    found = {}
    for r in rows:
        if r["code"].startswith("LANGUAGE_"):
            assert r["severity"] == "info" and r["priority"] == "low" and r["category"] == "language"
            found.setdefault(r["object_id"], set()).add((r["code"], r["path"]))
    for oid, want in expected.items():
        assert found.get(oid, set()) == want, (oid, found.get(oid), want)
    assert set(found) <= set(expected)
    lg = summary["language"]
    assert lg["state"] == "on" and lg["texts"] == 6 and lg["objects"] == 6 and lg["tag_mismatch"] == 1
    assert {x["language"] for x in lg["by_language"]} == {"nl", "fr", "de", "ru", "zh", "es"}
    assert summary["settings"]["language_check"] == "en"
    # messages describe the language, never quote the text
    for r in rows:
        if r["code"].startswith("LANGUAGE_"):
            assert "phishing" not in r["message"].lower() and "groep" not in r["message"]
    # low priority: last section of the report, after everything that matters more
    page = (out / "summary.html").read_text(encoding="utf-8")
    assert page.index("Language (low priority)") > page.index("<h2>Dataset</h2>")
    assert page.index("Language (low priority)") < page.index("<h2>Sources</h2>")
    # never part of the quality score or the urgent/recommendation tables
    assert all(not x["code"].startswith("LANGUAGE_") for x in summary["urgent_fixes"]
               + summary["recommendations"])


@needs_langid
@pytest.mark.parametrize("workers", ["1", "2"])
def test_language_check_covers_all_prose_but_not_names_or_observed_values(tmp_path, workers):
    objs, expected = gen.language_scope_cases()
    data = tmp_path / "scope.json"
    data.write_text(json.dumps(gen.bundle(objs), ensure_ascii=False), encoding="utf-8")
    summary, rows, _ = run_audit(tmp_path, data, extra=("--skip-schema", "--workers", workers))
    found = {}
    for r in rows:
        if r["code"].startswith("LANGUAGE_"):
            found.setdefault(r["object_id"], set()).add((r["code"], r["path"]))
    for oid, want in expected.items():
        assert found.get(oid, set()) == want, (oid, found.get(oid), want)
    assert set(found) <= set(expected)
    assert summary["language"]["texts"] == 11 and summary["language"]["objects"] == 10


def test_language_spec_properties_match_the_oasis_schemas():
    """Every property of the validator's STIX 2.1 schemas is a known spec property, so
    that only custom properties are walked as free text."""
    import stix2validator
    from stix_data_quality.language import SPEC_PROPERTIES
    base = Path(stix2validator.__file__).parent / "schemas-2.1" / "schemas"
    missing = set()
    for sub in ("sdos", "sros", "observables", "common"):
        for f in (base / sub).glob("*.json"):
            props = json.loads(f.read_text(encoding="utf-8")).get("allOf", [{}])
            for part in props if isinstance(props, list) else [props]:
                missing |= set(part.get("properties", {})) - SPEC_PROPERTIES
    assert not missing, sorted(missing)


@needs_langid
def test_language_check_does_not_change_scores_and_can_be_switched_off(tmp_path):
    objs, _ = gen.language_cases()
    data = tmp_path / "lang.json"
    data.write_text(json.dumps(gen.bundle(objs), ensure_ascii=False), encoding="utf-8")
    on, rows_on, _ = run_audit(tmp_path / "on", data, extra=("--skip-schema",))
    off, rows_off, out = run_audit(tmp_path / "off", data, extra=("--skip-schema", "--no-language-check"))
    assert off["language"]["state"] == "off" and off["settings"]["language_check"] == "off"
    assert not [r for r in rows_off if r["code"].startswith("LANGUAGE_")]
    assert on["quality_scores_pct"] == off["quality_scores_pct"]
    assert on["overall_quality_pct"] == off["overall_quality_pct"]
    assert "Language (low priority)" not in (out / "summary.html").read_text(encoding="utf-8")
    # another preferred language: the Dutch text is now fine, the English ones are not
    nl, rows_nl, _ = run_audit(tmp_path / "nl", data, extra=("--skip-schema", "--language", "nl"))
    langs = {x["language"] for x in nl["language"]["by_language"]}
    assert "nl" not in langs and "en" in langs


def test_language_check_without_py3langid(tmp_path):
    data = tmp_path / "basic.json"
    json.dump(gen.bundle(gen.basic()), open(data, "w"))
    out = tmp_path / "o"
    code = ("import sys; sys.modules['py3langid'] = None; "
            "from stix_data_quality.cli import main; sys.exit(main())")
    proc = subprocess.run([sys.executable, "-c", code, "-i", str(data), "-o", str(out),
                           "--workers", "1", "--skip-schema"],
                          capture_output=True, text=True, env=ENV)
    assert proc.returncode in (0, 1), proc.stderr
    assert "py3langid not installed" in proc.stderr
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["language"]["state"] == "unavailable"
    assert "Language check not run" in (out / "summary.html").read_text(encoding="utf-8")


@needs_langid
def test_language_detection_runs_with_the_network_disabled():
    code = ("import stix_data_quality, socket\n"
            "from stix_data_quality.language import detect\n"
            "try:\n    socket.create_connection(('192.0.2.1', 443), timeout=1)\n"
            "    raise SystemExit('network reachable')\n"
            "except stix_data_quality.offline.NetworkDisabledError:\n    pass\n"
            "r = detect('De groep stuurt gerichte phishingmails met kwaadaardige bijlagen naar ministeries.')\n"
            "assert r and r[0] == 'nl', r\nprint('ok')\n")
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=ENV)
    assert proc.returncode == 0 and "ok" in proc.stdout, proc.stderr


def test_language_text_cleaning():
    from stix_data_quality.language import clean_text, long_enough
    text = ("See https://example.org/a/b and hxxp://bad[.]example/x, 198.51.100.7, "
            "d41d8cd98f00b204e9800998ecf8427f, indicator--6f1c2a7e-3b9d-4c51-8a0e-2d7f4b9c1e03, "
            "CVE-2024-12345, T1566.001, C:\\Windows\\System32\\cmd.exe and `rm -rf /tmp/x`")
    cleaned = clean_text(text)
    for noise in ("example.org", "198.51", "d41d8", "indicator--", "CVE-", "T1566", "System32", "rm -rf"):
        assert noise not in cleaned, (noise, cleaned)
    assert not long_enough(cleaned)
    assert clean_text("[the report](https://example.org/x) says") == "the report says"


# --------------------------------------------------------------------------
# URL spelling and pattern object paths
# --------------------------------------------------------------------------

URL_PATH_CODES = {"URL_EDGE_CHARACTER", "URL_SCHEME_MALFORMED", "URL_NOT_PERCENT_ENCODED",
                  "URL_PIPE_CHARACTER", "URL_DEFANGED", "PATTERN_OBJECT_TYPE_UNKNOWN",
                  "PATTERN_PROPERTY_UNKNOWN", "PATTERN_CUSTOM_PATH", "OBSERVABLE_URL_INVALID",
                  "EXTREF_URL_INVALID", "FP_RESERVED_DOMAIN"}


@pytest.mark.parametrize("workers", ["1", "2"])
def test_url_and_pattern_path_checks_hit_only_the_right_objects(tmp_path, workers):
    objs, expected = gen.url_pattern_cases()
    data, tlds = tmp_path / "urls.json", tmp_path / "tlds.txt"
    json.dump(gen.bundle(objs), open(data, "w"))
    tlds.write_text("NL\nCOM\n")
    summary, rows, _ = run_audit(tmp_path, data, extra=(
        "--skip-schema", "--tld-list", str(tlds), "--workers", workers))
    case = {o["id"]: o.get("x_case") for o in objs}
    found = {}
    for r in rows:
        if r["code"] in URL_PATH_CODES:
            found.setdefault(case.get(r["object_id"]), set()).add(r["code"])
    assert found == expected
    sev = {(r["code"], r["severity"], r["priority"]) for r in rows if r["code"] in URL_PATH_CODES}
    assert ("URL_EDGE_CHARACTER", "warning", "urgent") in sev
    assert ("URL_PIPE_CHARACTER", "info", "standard") in sev
    assert ("PATTERN_CUSTOM_PATH", "info", "standard") in sev
    assert ("PATTERN_PROPERTY_UNKNOWN", "warning", "standard") in sev
    msgs = {r["message"] for r in rows}
    assert any("did you mean 'value'" in m for m in msgs)
    assert any("(use domain-name:value)" in m for m in msgs)
    # informational findings never lower the consistency score
    assert "URL_PIPE_CHARACTER" not in {x["code"] for x in summary["urgent_fixes"]}


def test_url_findings_unit():
    from stix_data_quality.urls import url_findings

    def codes(v, **kw):
        return {c for c, _ in url_findings(v, **kw)}
    assert codes("https://https://shop.example.nl/") == {"URL_SCHEME_MALFORMED"}
    assert codes("http://http://shop.example.nl/") == {"URL_SCHEME_MALFORMED"}
    assert codes("https.//shop.example.nl/") == {"URL_SCHEME_MALFORMED"}
    assert codes("http:/shop.example.nl/") == {"URL_SCHEME_MALFORMED"}
    for ch in '|"\'\\<>`{}^ \t':
        assert "URL_EDGE_CHARACTER" in codes(ch + "https://shop.example.nl/"), repr(ch)
    assert codes("https://shop.example.nl/x\n") == {"URL_EDGE_CHARACTER"}
    for ch in '<>"\\`{}^ ':
        assert codes(f"https://shop.example.nl/a{ch}b") == {"URL_NOT_PERCENT_ENCODED"}, repr(ch)
    assert codes("https://shop.example.nl/a|b") == {"URL_PIPE_CHARACTER"}
    assert codes("hxxp://shop.example.nl/") == {"URL_DEFANGED"}
    assert codes("https://shop(.)example.nl/") == {"URL_DEFANGED"}
    assert codes("hxxp://shop.example.nl/", defanged_ok=True) == set()
    # valid URLs: apostrophe (RFC 3986 sub-delim), encoded characters, ports, case
    for ok in ("https://shop.example.nl/it's", "https://shop.example.nl/a%20b%7Cc",
               "HTTPS://Shop.Example.nl:8443/a?b=c&d=e#f", "ftp://files.example.nl/a.zip",
               "https://shop.example.nl/a'b'", "https://198.51.100.7/x"):
        assert codes(ok) == set(), ok


def test_pattern_path_unit():
    from stix_data_quality.pattern_paths import check_path
    from stix_data_quality.patterns import analyze_pattern

    def code(pattern):
        _, info = analyze_pattern(pattern)
        hits = [check_path(t, p) for t, p, _, _ in info["comparisons"]]
        return {h[0] if h else None for h in hits}
    assert code("[url:value = 'a']") == {None}
    assert code("[hostname:value = 'a']") == {"PATTERN_OBJECT_TYPE_UNKNOWN"}
    for t in ("phone-number", "text", "user-agent"):
        assert code(f"[{t}:value = 'a']") == {"PATTERN_OBJECT_TYPE_UNKNOWN"}
    assert code("[file:nmae = 'a']") == {"PATTERN_PROPERTY_UNKNOWN"}
    assert code("[file:hashes.MD5 = '5d41402abc4b2a76b9719d911017c592']") == {None}
    assert code("[file:hashes.SSDEEP = '3:a:b']") == {None}
    assert code("[file:parent_directory_ref.path = 'C:\\\\tmp']") == {None}
    assert code("[file:parent_directory_ref.name = 'a']") == {"PATTERN_PROPERTY_UNKNOWN"}
    assert code("[file:extensions.'ntfs-ext'.alternate_data_streams[0].name = 'a']") == {None}
    assert code("[file:extensions.'ntfs-ext'.alternate_data_streams[0].nmae = 'a']") == \
        {"PATTERN_PROPERTY_UNKNOWN"}
    assert code("[process:extensions.'windows-service-ext'.service_dll_refs[*].name = 'a']") == {None}
    assert code("[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = 'a']") \
        == {None}
    assert code("[user-account:extensions.'unix-account-ext'.shell = 'a']") == {None}
    assert code("[x509-certificate:x509_v3_extensions.key_usage = 'a']") == {None}
    assert code("[email-message:body_multipart[*].body_raw_ref.name = 'a']") == {None}
    assert code("[file:contains_refs[*].value = 'a']") == {None}
    assert code("[x-acme:value = 'a']") == {"PATTERN_CUSTOM_PATH"}
    assert code("[url:x_score = 1]") == {"PATTERN_CUSTOM_PATH"}
    assert code("[file:extensions.'extension-definition--4527e5de-8572-446a-a57a-706f15467461'"
                ".foo = 'a']") == {"PATTERN_CUSTOM_PATH"}


def test_pattern_path_table_matches_the_oasis_schemas():
    """Every property in the validator's STIX 2.1 SCO schemas is in the table, and
    every property in the table occurs in that type's schema."""
    import stix2validator
    from stix_data_quality.pattern_paths import COMMON, EXTENSIONS, SCO_PROPERTIES
    base = Path(stix2validator.__file__).parent / "schemas-2.1" / "schemas" / "observables"
    files = {f.stem: f for f in base.glob("*.json")}
    assert set(files) == set(SCO_PROPERTIES)
    for kind, f in files.items():
        schema = json.loads(f.read_text(encoding="utf-8"))
        text = f.read_text(encoding="utf-8")
        props = set(schema.get("properties", {}))
        for part in schema.get("allOf", []):
            props |= set(part.get("properties", {}))
        table = set(SCO_PROPERTIES[kind]) | set(COMMON)
        assert props <= table, (kind, props - table)
        for name in SCO_PROPERTIES[kind]:
            assert f'"{name}"' in text, (kind, name)
        all_text = "".join(x.read_text(encoding="utf-8") for x in files.values())
        for ext, props_ in EXTENSIONS.get(kind, {}).items():
            assert ext in text or ext in all_text, (kind, ext)
            for name in props_:
                assert f'"{name}"' in all_text, (kind, ext, name)
