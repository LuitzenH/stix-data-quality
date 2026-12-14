"""STIX type sets, predefined markings, TLP helpers and shared regular expressions."""

import re


# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

SDO_TYPES = {
    "attack-pattern", "campaign", "course-of-action", "grouping", "identity",
    "incident", "indicator", "infrastructure", "intrusion-set", "location",
    "malware", "malware-analysis", "note", "observed-data", "opinion",
    "report", "threat-actor", "tool", "vulnerability",
}
SRO_TYPES = {"relationship", "sighting"}
META_TYPES = {"marking-definition", "language-content", "extension-definition"}
CONTAINER_TYPES = {"report", "grouping", "note", "opinion", "observed-data"}

# Predefined marking definitions. They are often referenced without being
# included in an export, so they count as resolved.
# Verified 2026-12-10 against:
#  - STIX 2.1 OS spec, section 7.2.1.4 (TLP 1.0)
#    https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
#  - oasis-open/cti-stix-common-objects, extension-definition-specifications/
#    tlp-2.0/examples (extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d)
#    and pap-marking-definition-f8d/examples
#    (extension-definition--f8d78575-edfd-406e-8e84-6162a8450f5b)
WELL_KNOWN_MARKINGS = {
    # TLP 1.0 (STIX 2.1 spec, section 7.2.1.4)
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9": "TLP:WHITE",
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da": "TLP:GREEN",
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82": "TLP:AMBER",
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed": "TLP:RED",
    # TLP 2.0 (OASIS TLP 2.0 marking extension)
    "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487": "TLP:CLEAR",
    "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb": "TLP:GREEN",
    "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421": "TLP:AMBER",
    "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003": "TLP:AMBER+STRICT",
    "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1": "TLP:RED",
    # PAP (OASIS PAP marking extension)
    "marking-definition--ad15a0cd-55b6-4588-a14c-a66105329b92": "PAP:CLEAR",
    "marking-definition--a3bea94c-b469-41dc-9cfe-d6e7daba7730": "PAP:WHITE",
    "marking-definition--c43594d1-4b11-4c59-93ab-1c9b14d53ce9": "PAP:GREEN",
    "marking-definition--60f8932b-e51e-4458-b265-a2e8be9a80ab": "PAP:AMBER",
    "marking-definition--740d36e5-7714-4c30-961a-3ae632ceee0e": "PAP:RED",
}

# TLP version of the predefined marking definitions above.
TLP_VERSION_OF_ID = {
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9": "1.0",
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da": "1.0",
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82": "1.0",
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed": "1.0",
    "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487": "2.0",
    "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb": "2.0",
    "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421": "2.0",
    "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003": "2.0",
    "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1": "2.0",
}
TLP2_ID_BY_LEVEL = {"CLEAR": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
                    "GREEN": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
                    "AMBER": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
                    "AMBER+STRICT": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
                    "RED": "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1"}
TLP2_EXTENSION = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"


def tlp_version(obj):
    """'1.0', '2.0' or None for a marking-definition object."""
    if obj.get("id") in TLP_VERSION_OF_ID:
        return TLP_VERSION_OF_ID[obj["id"]]
    if obj.get("definition_type") == "tlp":
        return "1.0"  # TLP 1.0 form in the STIX 2.1 spec (definition.tlp)
    ext = obj.get("extensions")
    if isinstance(ext, dict) and TLP2_EXTENSION in ext:
        return "2.0"
    label = str(obj.get("name") or "").upper().replace(" ", "")
    if label in ("TLP:WHITE",):
        return "1.0"
    if label in ("TLP:CLEAR", "TLP:AMBER+STRICT"):
        return "2.0"
    return None


MARKING_PATHS = ("object_marking_refs", "granular_markings.marking_ref")

# code -> (category, description for the report)


# Hash of a zero-byte file.
EMPTY_FILE_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
}
# Special-use names: RFC 2606 (example*, .test, .example, .invalid, .localhost),
# RFC 6761 (localhost), RFC 6762 (.local).
RESERVED_DOMAINS = {"example.com", "example.net", "example.org", "localhost"}
RESERVED_TLDS = {"test", "example", "invalid", "localhost", "local"}
BROAD_PREFIX = {4: 16, 6: 32}  # prefixes shorter than this are "very broad"
TLP_RANK = {"CLEAR": 0, "WHITE": 0, "GREEN": 1, "AMBER": 2, "AMBER+STRICT": 3, "RED": 4}
TLP_RE = re.compile(r"^TLP:\s*(CLEAR|WHITE|GREEN|AMBER\+STRICT|AMBER|RED)\b", re.I)
# Objects that explain *why* something is malicious. An indicator has threat
# context when it is linked to one of these, directly or via its observable.
THREAT_TYPES = {"malware", "threat-actor", "intrusion-set", "campaign", "attack-pattern",
                "tool", "vulnerability", "infrastructure", "incident"}
ENTITY_NAME_TYPES = {"identity", "malware", "threat-actor", "intrusion-set", "tool", "campaign",
                     "attack-pattern", "vulnerability", "infrastructure"}
ATTACK_SOURCES = {"mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"}

HEX_LENGTHS = {
    "MD5": 32, "SHA1": 40, "SHA224": 56, "SHA256": 64, "SHA384": 96,
    "SHA512": 128, "SHA3224": 56, "SHA3256": 64, "SHA3384": 96,
    "SHA3512": 128, "RIPEMD160": 40,
}
UUID_ID = re.compile(r"^(?P<kind>[a-z][a-z0-9-]*)--(?P<uuid>[0-9a-fA-F-]{36})$")
LOOKS_LIKE_ID = re.compile(r"^[a-z][a-z0-9-]*--[0-9a-fA-F-]{36}$")
MAC48 = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
HASH_KEY = re.compile(r"^[A-Za-z0-9_-]+$")
HEX = re.compile(r"^[0-9a-fA-F]+$")
SSDEEP = re.compile(r"^[0-9]+:[A-Za-z0-9+/]+:[A-Za-z0-9+/]+$")
STIX_TS = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z$")
INDEX_SUFFIX = re.compile(r"\[\d+\]")
PROPERTY = r"[a-z][a-z0-9-]*:[A-Za-z0-9_.*\[\]'-]+"
LITERAL = r"'(?:\\.|[^'\\])*'"
PATTERN_COMPARE = re.compile(
    rf"(?<![A-Za-z0-9_-])(?P<path>{PROPERTY})\s*"
    rf"(?P<operator>!=|=|ISSUBSET|ISSUPERSET)\s*(?P<literal>{LITERAL})",
    re.IGNORECASE,
)
PATTERN_IN = re.compile(
    rf"(?<![A-Za-z0-9_-])(?P<path>{PROPERTY})\s+IN\s*"
    rf"\((?P<literals>{LITERAL}(?:\s*,\s*{LITERAL})*)\)",
    re.IGNORECASE,
)
STRING_LITERAL = re.compile(LITERAL)
PATTERN_HASH_KEY = re.compile(r"(?:^|[.:])hashes\.(?:'([^']+)'|([A-Za-z0-9_-]+))$", re.I)


def tlp_rank(label):
    if not isinstance(label, str):
        return None
    m = TLP_RE.match(label.strip())
    return TLP_RANK[m.group(1).upper()] if m else None


def combo_label(labels):
    """Stable label for a set of marking names: TLP first, then the rest."""
    tlp = sorted((x for x in labels if tlp_rank(x) is not None), key=tlp_rank)
    rest = sorted(x for x in labels if tlp_rank(x) is None)
    return " + ".join(tlp + rest)


TLP_NAME = {0: "CLEAR/WHITE", 1: "GREEN", 2: "AMBER", 3: "AMBER+STRICT", 4: "RED"}
CONTEXT_FREE_TYPES = {"observed-data", "identity", "location"}
LEAK_SENSITIVE_TYPES = ("indicator", "observed-data", "sighting", "relationship", "note",
                        "opinion", "incident", "infrastructure")


def type_category(stix_id):
    kind = stix_id.split("--", 1)[0] if isinstance(stix_id, str) else ""
    if kind in SDO_TYPES:
        return "sdo"
    if kind in SRO_TYPES:
        return "sro"
    if kind in META_TYPES:
        return "meta"
    return "sdo" if kind.startswith("x-") else "sco"


def is_context_object(stix_id):
    kind = stix_id.split("--", 1)[0] if isinstance(stix_id, str) else ""
    return 1 if type_category(stix_id) == "sdo" and kind not in CONTEXT_FREE_TYPES else 0


def pct(part, total):
    return round(100.0 * part / total, 1) if total else None


MARKING_SLICES = [  # key, label, color, hatched
    ("tlp0", "TLP:CLEAR / WHITE", "#b8c0c8", False),
    ("tlp1", "TLP:GREEN", "#008a17", False),
    ("tlp2", "TLP:AMBER", "#f2a600", False),
    ("tlp3", "TLP:AMBER+STRICT", "#a35f00", True),
    ("tlp4", "TLP:RED", "#ec4647", False),
    ("multi", "Conflicting TLP levels", "#ee7fac", False),
    ("other", "Other markings only (no TLP)", "#257de0", False),
    ("none", "No marking", "#59636e", False),
]
