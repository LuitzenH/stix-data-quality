"""Finding codes: category, description, severity, priority and fix advice."""


CODE_INFO = {
    # structure
    "INPUT_ERROR": ("structure", "File could not be read (completely)"),
    "ROOT_TYPE": ("structure", "Root object is not a bundle"),
    "BUNDLE_ID": ("structure", "Invalid bundle ID"),
    "OBJECT_NOT_OBJECT": ("structure", "Item in objects array is not a JSON object"),
    "ID_MISSING": ("structure", "STIX ID missing"),
    "ID_FORMAT": ("structure", "STIX ID is not type--UUID"),
    "ID_TYPE_MISMATCH": ("structure", "ID prefix differs from type"),
    "UUID_VERSION": ("structure", "UUID is not version 4 or 5"),
    "ID_UUID": ("structure", "Invalid UUID part"),
    "TIMESTAMP_FORMAT": ("structure", "Timestamp is not a valid STIX timestamp"),
    "TIMESTAMP_ORDER": ("structure", "Timestamps in wrong order"),
    "HASH_TYPE": ("structure", "Hash value is not a string"),
    "HASH_ALGORITHM_NAME": ("structure", "Invalid hash algorithm name"),
    "HASH_FORMAT": ("structure", "Hash has wrong length or characters"),
    "HASH_SSDEEP": ("structure", "Invalid SSDEEP"),
    "HASH_TLSH": ("structure", "Invalid TLSH"),
    "HASH_UNKNOWN_ALGORITHM": ("structure", "Unknown hash algorithm (not checked)"),
    "HASHES_NOT_OBJECT": ("structure", "hashes is not an object"),
    "IPV4_INVALID": ("structure", "Invalid IPv4 address"),
    "IPV6_INVALID": ("structure", "Invalid IPv6 address"),
    "MAC_INVALID": ("structure", "Invalid MAC address"),
    "STIX_PATTERN": ("structure", "STIX pattern violates grammar"),
    "STIX_PATTERN_MORE_ERRORS": ("structure", "More pattern errors than shown"),
    "STIX_PATTERN_EXCEPTION": ("structure", "Pattern validator failed"),
    "STIX_SCHEMA": ("structure", "Schema error (OASIS validator)"),
    "STIX_BEST_PRACTICE": ("structure", "Best-practice warning (OASIS validator)"),
    "SCHEMA_VALIDATOR_EXCEPTION": ("structure", "Schema validator failed"),
    "VALIDATOR_CHECK_FAILED": ("structure", "A best-practice check of the OASIS validator failed; only MUST rules were checked"),
    "VERSION_CONFLICT": ("versions", "Same id + modified with different content"),
    "DUPLICATE_OBJECT": ("versions", "Identical object occurs more than once"),
    "SCO_CONTENT_DIFFERS": ("versions", "Same SCO ID with different content"),
    # quality
    "MARKING_MISSING": ("marking", "Object without marking (TLP/statement)"),
    "MARKING_UNRESOLVED": ("marking", "Marking reference not found"),
    "AUTHOR_MISSING": ("author", "SDO/SRO without created_by_ref"),
    "AUTHOR_NOT_IDENTITY": ("author", "created_by_ref does not point to an identity"),
    "AUTHOR_UNRESOLVED": ("author", "Author identity not in dataset"),
    "INDICATOR_CONTEXTLESS": ("context", "Indicator without any context (no threat relationship, sighting, labels or meaningful description)"),
    # references
    "REFERENCE_MISSING": ("references", "Reference to object not in dataset"),
    "RELATIONSHIP_DANGLING": ("references", "Relationship with missing source/target"),
    # urgent: false positives (1)
    "FP_NON_PUBLIC_IP": ("false-positive", "Indicator matches a non-public IP range"),
    "FP_BROAD_CIDR": ("false-positive", "Indicator matches a very broad CIDR range"),
    "FP_EMPTY_FILE_HASH": ("false-positive", "Indicator matches the hash of an empty file"),
    "FP_RESERVED_DOMAIN": ("false-positive", "Indicator matches a reserved/special-use domain"),
    "FP_WARNINGLIST": ("false-positive", "Indicator value is on a warninglist/allowlist"),
    # urgent: markings (2)
    "MARKING_MULTIPLE_TLP": ("marking", "Object carries more than one TLP level"),
    "MARKING_NO_TLP": ("marking", "Object has markings but no TLP"),
    "MARKING_RELATIONSHIP_LEAK": ("marking", "Relationship has a less restrictive TLP than its endpoints"),
    "MARKING_CONTAINER_MISMATCH": ("marking", "Object less restrictive than the report/grouping it is in"),
    "MARKING_TLP_VERSION_MIX": ("marking", "TLP 1.0 marking in a dataset that also uses TLP 2.0"),
    # urgent: indicator context
    "INDICATOR_THIN_CONTEXT": ("context", "Indicator with only labels/description, not linked to a threat object"),
    # urgent: freshness (3)
    "INDICATOR_EXPIRED": ("freshness", "Indicator expired (valid_until passed) but not revoked"),
    "INDICATOR_STALE": ("freshness", "Indicator without valid_until and not updated for a long time"),
    # urgent: relationships (6)
    "RELATIONSHIP_TYPE_UNEXPECTED": ("relationships", "Relationship type not defined in STIX 2.1 for these object types"),
    "RELATIONSHIP_SELF": ("relationships", "Relationship from an object to itself"),
    "RELATIONSHIP_TO_REVOKED": ("relationships", "Active relationship to a revoked object"),
    # recommendations
    "CONFIDENCE_MISSING": ("confidence", "Indicator/relationship without confidence"),
    "DUPLICATE_ENTITY_NAME": ("duplicates", "Same name/alias in multiple objects of the same type"),
    "EXTERNAL_REFERENCES_MISSING": ("provenance", "Report/indicator/vulnerability without external_references"),
    "ATTACK_ID_MISSING": ("provenance", "Attack pattern without MITRE ATT&CK ID"),
    "LABEL_VARIANTS": ("metadata", "Same label written in different ways"),
    "DESCRIPTION_TOO_SHORT": ("metadata", "Very short description"),
    "DESCRIPTION_BOILERPLATE": ("metadata", "Same description reused on many objects"),
    "INDICATOR_NO_TYPES": ("metadata", "Indicator without indicator_types"),
    "INDICATOR_NO_KILL_CHAIN": ("metadata", "Indicator without kill_chain_phases"),
    "TIMESTAMP_FUTURE": ("timestamps", "created/modified lies in the future"),
    "REPORT_EMPTY": ("reports", "Report/grouping without object_refs"),
    "REPORT_OBSERVABLES_ONLY": ("reports", "Report/grouping that only contains observables"),
    # overlap and duplicates
    "INDICATOR_DUPLICATE": ("duplicates", "Duplicate indicator (same author, different IDs)"),
    "SCO_DUPLICATE": ("duplicates", "SCO duplicate (non-deterministic ID)"),
    "HASH_PAIRING_CONFLICT": ("duplicates", "Conflicting hash pairing"),
    "HASH_COVERED_BY_MULTIHASH": ("duplicates", "Hash already covered by multihash object"),
    "SCO_ID_NOT_DETERMINISTIC": ("duplicates", "SCO ID is not the deterministic UUIDv5 of its ID-contributing properties"),
    "VALUE_MULTIPLE_SOURCES": ("overlap", "Value reported by multiple sources"),
    # consistency and completeness
    "LOCATION_COORDINATES_INVALID": ("structure", "Latitude/longitude missing in pairs or out of range"),
    "LOCATION_EMPTY": ("structure", "Location without region, country or coordinates"),
    "NETWORK_TRAFFIC_ACTIVE_END": ("structure", "Network traffic with is_active true and an end time"),
    "LOCATION_WRONG_FIELD": ("consistency", "Region or country stored as city or name"),
    "REFERENCE_TO_INVALID_OBJECT": ("references", "Reference to an object that strict STIX consumers refuse"),
    "LOCATION_COUNTRY_INVALID": ("consistency", "Country is not an ISO 3166-1 alpha-2 code"),
    "LOCATION_NAME_COUNTRY_MISMATCH": ("consistency", "Location name and country code disagree"),
    "LOCATION_ADMIN_AREA_INVALID": ("consistency", "Administrative area is not a valid ISO 3166-2 code for the country"),
    "LOCATION_DUPLICATE": ("consistency", "Same country or city in several location objects"),
    "LOCATION_NAME_VARIANTS": ("consistency", "Same country or city written in different ways"),
    "VOCAB_VARIANT": ("consistency", "Spelling variant of an open-vocabulary value"),
    "INDICATOR_OBSERVABLE_MISMATCH": ("consistency", "Indicator value differs from the observable it is based on"),
    "EXTREF_CVE_INVALID": ("consistency", "Malformed CVE identifier"),
    "EXTREF_ATTACK_ID_INVALID": ("consistency", "Malformed MITRE ATT&CK identifier"),
    "EXTREF_URL_INVALID": ("consistency", "External reference URL is not valid"),
    "EXTREF_DUPLICATE": ("consistency", "Duplicate external reference in one object"),
    "EXTREF_SOURCE_VARIANTS": ("consistency", "Same reference source written in different ways"),
    "VULN_CVE_REFERENCE_MISSING": ("consistency", "Vulnerability named after a CVE without a CVE reference"),
    "KILL_CHAIN_NAME_VARIANT": ("consistency", "Kill chain name written differently from the standard name"),
    "KILL_CHAIN_PHASE_UNKNOWN": ("consistency", "Phase does not exist in this kill chain"),
    "KILL_CHAIN_FORMAT": ("consistency", "Kill chain phase not lower case with hyphens"),
    "OBSERVABLE_DOMAIN_INVALID": ("consistency", "Domain name is not syntactically valid"),
    "OBSERVABLE_TLD_UNKNOWN": ("consistency", "Unknown top-level domain"),
    "OBSERVABLE_EMAIL_INVALID": ("consistency", "E-mail address is not valid"),
    "OBSERVABLE_URL_INVALID": ("consistency", "URL is not valid"),
    "OBSERVABLE_ASN_INVALID": ("consistency", "AS number out of range"),
    "URL_EDGE_CHARACTER": ("consistency", "URL starts or ends with whitespace or a stray character"),
    "URL_SCHEME_MALFORMED": ("consistency", "URL with a doubled or misspelled scheme"),
    "URL_NOT_PERCENT_ENCODED": ("consistency", "URL path or query has characters that must be percent-encoded"),
    "URL_PIPE_CHARACTER": ("consistency", "URL path or query contains '|'"),
    "URL_DEFANGED": ("consistency", "URL value is defanged"),
    "PATTERN_OBJECT_TYPE_UNKNOWN": ("consistency", "Pattern uses an object type that is not in STIX 2.1"),
    "PATTERN_PROPERTY_UNKNOWN": ("consistency", "Pattern uses a property or extension that is not in STIX 2.1"),
    "PATTERN_CUSTOM_PATH": ("consistency", "Pattern uses a custom object type, property or extension"),
    "INCOMPLETE_OBJECT": ("completeness", "Object misses fields analysts expect"),
    # low priority (end of the report)
    "LANGUAGE_NOT_PREFERRED": ("language", "Text is not in the preferred language (English)"),
    "LANGUAGE_TAG_MISMATCH": ("language", "lang says English but the text is another language"),
}

URGENT_CODES = {
    "FP_NON_PUBLIC_IP", "FP_BROAD_CIDR", "FP_EMPTY_FILE_HASH", "FP_RESERVED_DOMAIN",
    "FP_WARNINGLIST", "MARKING_MULTIPLE_TLP", "MARKING_NO_TLP",
    "MARKING_RELATIONSHIP_LEAK", "MARKING_CONTAINER_MISMATCH", "INDICATOR_EXPIRED",
    "INDICATOR_STALE", "INDICATOR_THIN_CONTEXT", "RELATIONSHIP_TYPE_UNEXPECTED", "RELATIONSHIP_SELF",
    "RELATIONSHIP_TO_REVOKED", "INDICATOR_DUPLICATE", "SCO_DUPLICATE",
    "HASH_PAIRING_CONFLICT", "INDICATOR_OBSERVABLE_MISMATCH", "URL_EDGE_CHARACTER",
}
RECOMMENDATION_CODES = {
    "CONFIDENCE_MISSING", "DUPLICATE_ENTITY_NAME",
    "EXTERNAL_REFERENCES_MISSING", "ATTACK_ID_MISSING", "LABEL_VARIANTS",
    "DESCRIPTION_TOO_SHORT", "DESCRIPTION_BOILERPLATE", "INDICATOR_NO_TYPES",
    "INDICATOR_NO_KILL_CHAIN", "TIMESTAMP_FUTURE", "REPORT_EMPTY",
    "REPORT_OBSERVABLES_ONLY", "HASH_COVERED_BY_MULTIHASH", "VOCAB_VARIANT",
    "MARKING_TLP_VERSION_MIX",
    "LOCATION_NAME_VARIANTS", "EXTREF_DUPLICATE", "EXTREF_SOURCE_VARIANTS",
    "VULN_CVE_REFERENCE_MISSING", "KILL_CHAIN_PHASE_UNKNOWN", "KILL_CHAIN_FORMAT",
    "INCOMPLETE_OBJECT",
}


# Low priority: shown at the end of the report, never part of the quality score.
LOW_CODES = {"LANGUAGE_NOT_PREFERRED", "LANGUAGE_TAG_MISMATCH"}


def code_priority(code):
    if code in LOW_CODES:
        return "low"
    if code in URGENT_CODES:
        return "urgent"
    if code in RECOMMENDATION_CODES:
        return "recommendation"
    return "standard"


# Warnings that are neither urgent nor recommendations.
WARNING_CODES = {
    "VALIDATOR_CHECK_FAILED",
    "SCO_ID_NOT_DETERMINISTIC", "LOCATION_WRONG_FIELD", "LOCATION_COUNTRY_INVALID", "LOCATION_NAME_COUNTRY_MISMATCH",
    "LOCATION_ADMIN_AREA_INVALID", "LOCATION_DUPLICATE", "EXTREF_CVE_INVALID",
    "EXTREF_ATTACK_ID_INVALID", "EXTREF_URL_INVALID", "KILL_CHAIN_NAME_VARIANT",
    "OBSERVABLE_DOMAIN_INVALID", "OBSERVABLE_TLD_UNKNOWN", "OBSERVABLE_EMAIL_INVALID",
    "OBSERVABLE_URL_INVALID", "OBSERVABLE_ASN_INVALID",
    "URL_SCHEME_MALFORMED", "URL_NOT_PERCENT_ENCODED", "URL_DEFANGED",
    "PATTERN_OBJECT_TYPE_UNKNOWN", "PATTERN_PROPERTY_UNKNOWN",
}


def code_severity(code):
    return "warning" if code in URGENT_CODES or code in WARNING_CODES else "info"


CODE_ADVICE = {
    "LANGUAGE_NOT_PREFERRED": "Translate the text to English, or add an English version (a language-content object can hold translations); set lang to the language of the text.",
    "LANGUAGE_TAG_MISMATCH": "Correct the lang property, or translate the text.",
    "VALIDATOR_CHECK_FAILED": "Fix the STIX_SCHEMA errors of the object (usually a property of the wrong type); the best-practice checks then run again.",
    "FP_NON_PUBLIC_IP": "Revoke or remove; private, loopback, link-local, multicast, reserved and documentation ranges match internal traffic.",
    "FP_BROAD_CIDR": "Narrow the range or remove it; broad ranges block or alert on large parts of the internet.",
    "FP_EMPTY_FILE_HASH": "Remove; every empty file matches this hash.",
    "FP_RESERVED_DOMAIN": "Remove; reserved names (RFC 2606/6761/6762) never identify a real threat.",
    "FP_WARNINGLIST": "Review and revoke unless there is strong evidence; the value is on a known-benign list.",
    "MARKING_MULTIPLE_TLP": "Keep a single TLP level per object; conflicting levels make sharing rules ambiguous.",
    "MARKING_NO_TLP": "Add a TLP marking; PAP or statements alone do not define sharing boundaries.",
    "MARKING_RELATIONSHIP_LEAK": "Give the relationship at least the TLP of its most restrictive endpoint; otherwise it reveals the restricted object.",
    "MARKING_CONTAINER_MISMATCH": "Align the object's TLP with the report it comes from, or confirm the lower level is intended.",
    "INDICATOR_THIN_CONTEXT": "Link the indicator, or the observable it is based on, to the malware, actor, campaign, TTP or vulnerability it belongs to; otherwise nobody can tell why it is malicious. Revoke it if that context is unknown.",
    "INDICATOR_EXPIRED": "Revoke expired indicators or extend valid_until if they are still relevant.",
    "INDICATOR_STALE": "Set valid_until or review/revoke; indicators without expiry stay active forever.",
    "RELATIONSHIP_TYPE_UNEXPECTED": "Use a relationship type defined in the STIX 2.1 spec for this source/target, or related-to.",
    "RELATIONSHIP_SELF": "Remove; a relationship from an object to itself carries no information.",
    "RELATIONSHIP_TO_REVOKED": "Revoke the relationship as well, or point it to the replacing object.",
    "INDICATOR_DUPLICATE": "Use deterministic IDs in the import/connector and merge the objects into one indicator.",
    "SCO_DUPLICATE": "Generate SCO IDs as UUIDv5 from the ID-contributing properties (STIX 2.1 section 2.9) and merge the duplicates.",
    "HASH_PAIRING_CONFLICT": "Hashes of different files have been merged into one object; check the source and split the objects. (A true MD5/SHA-1 collision is possible but rare.)",
    "HASH_COVERED_BY_MULTIHASH": "Merge into the multihash object and keep author, markings, validity and relationships; do not just delete it.",
    "SCO_ID_NOT_DETERMINISTIC": "Let the producer generate SCO IDs as UUIDv5 from the ID-contributing properties, so the same observable always gets the same ID.",
    "MARKING_TLP_VERSION_MIX": "Move to TLP 2.0 (current FIRST standard): TLP:WHITE becomes TLP:CLEAR; for TLP:AMBER check whether AMBER or AMBER+STRICT matches the intended sharing.",
    "INDICATOR_OBSERVABLE_MISMATCH": "The indicator is linked to the wrong observable, or one of the two was edited; correct the value or the relationship.",
    "VOCAB_VARIANT": "Use the exact vocabulary value (lower case, hyphens) so filters and dashboards group it correctly.",
    "LOCATION_NAME_VARIANTS": "Pick one spelling per country/city and merge the location objects.",
    "EXTREF_DUPLICATE": "Remove the duplicate external reference.",
    "EXTREF_SOURCE_VARIANTS": "Use one source_name per source (e.g. mitre-attack, cve).",
    "VULN_CVE_REFERENCE_MISSING": "Add an external reference with source_name 'cve' and the CVE ID as external_id.",
    "KILL_CHAIN_PHASE_UNKNOWN": "Use a phase name of this kill chain (for ATT&CK: the tactic short name, e.g. initial-access).",
    "KILL_CHAIN_FORMAT": "Write kill chain names and phases in lower case with hyphens.",
    "URL_EDGE_CHARACTER": "Remove the stray character or whitespace; usually a leftover from HTML, JSON, CSV or a log line. As written the value never matches.",
    "URL_SCHEME_MALFORMED": "Write the scheme once and as scheme:// (e.g. https://); usually a copy/paste or parser error.",
    "URL_NOT_PERCENT_ENCODED": "Percent-encode the characters (space = %20, < = %3C, > = %3E, \" = %22, \\ = %5C, ` = %60, { = %7B, } = %7D, ^ = %5E) the way they appear on the wire.",
    "URL_PIPE_CHARACTER": "Usually harmless; '|' is sent as %7C, so write it that way if matching depends on it.",
    "URL_DEFANGED": "Store the real value and set defanged: true where needed; a defanged pattern or observable never matches traffic.",
    "PATTERN_OBJECT_TYPE_UNKNOWN": "Use a STIX 2.1 cyber-observable type (e.g. domain-name instead of hostname); define custom types with an extension-definition.",
    "PATTERN_PROPERTY_UNKNOWN": "Correct the property name; custom properties start with x_ or belong to an extension-definition.",
    "PATTERN_CUSTOM_PATH": "No fix needed if consumers know the custom type or property; standard tools ignore it.",
    "INCOMPLETE_OBJECT": "Fill in the missing fields; they are what analysts search and filter on.",
    "VALUE_MULTIPLE_SOURCES": "No fix needed: independent sources confirm the value. Useful for confidence scoring.",
    "CONFIDENCE_MISSING": "Set confidence (0-100) so consumers can weigh and filter the intelligence.",
    "DUPLICATE_ENTITY_NAME": "Merge or link (duplicate-of) objects describing the same entity.",
    "EXTERNAL_REFERENCES_MISSING": "Add the source (URL, report ID, CVE) as external reference.",
    "ATTACK_ID_MISSING": "Add the MITRE ATT&CK technique ID as external reference.",
    "LABEL_VARIANTS": "Normalise labels to one spelling (or a vocabulary/taxonomy).",
    "DESCRIPTION_TOO_SHORT": "Write a description that explains what the object is and why it matters.",
    "DESCRIPTION_BOILERPLATE": "Replace generic text with object-specific context.",
    "INDICATOR_NO_TYPES": "Set indicator_types (e.g. malicious-activity, anomalous-activity).",
    "INDICATOR_NO_KILL_CHAIN": "Add kill_chain_phases so detections can be placed in the attack chain.",
    "TIMESTAMP_FUTURE": "Fix the clock/time zone of the producing system.",
    "REPORT_EMPTY": "Add the objects the report describes or remove the empty report.",
    "REPORT_OBSERVABLES_ONLY": "Add the threat context (malware, actor, TTPs, indicators) the observables relate to.",
}
