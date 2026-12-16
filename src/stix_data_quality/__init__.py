"""stix-data-quality: data quality audit for a complete STIX 2.1 dataset.

Validates structure (OASIS schema, STIX pattern grammar, hashes, IPs, MAC
addresses, timestamps, IDs, duplicate versions) and runs dataset-wide quality
checks:

  * markings     - every object (except marking/extension definitions) carries
                   object_marking_refs or granular_markings, and they resolve
  * author       - every SDO/SRO has a created_by_ref that resolves to an identity
  * context      - indicators need threat context: a relationship to a threat
                   object (malware, actor, campaign, TTP, ...) directly or one
                   hop via their observable, or a sighting. Labels and a
                   meaningful description alone = thin; nothing = contextless
  * references   - all *_ref / *_refs resolve within the dataset
  * versions     - duplicate objects and conflicting versions
  * overlap      - same (normalised) value under different IDs: same author =
                   duplicate, different authors = confirmation by sources;
                   SCO IDs checked against the STIX 2.1 deterministic UUIDv5
  * hashes       - hashes already covered by a multihash object (merge advice)
                   and conflicting hash pairings (hashes of different files)
  * consistency  - ISO 3166 countries/administrative areas, duplicate and
                   variant locations, vocabulary spelling variants, indicator
                   vs observable values, CVE/ATT&CK IDs, URLs, kill chains,
                   domain/e-mail/URL/AS syntax and unknown TLDs
  * completeness - fields analysts expect per object type
  * language     - prose not in the preferred language (low priority, optional
                   py3langid, offline)

Urgent fixes (severity warning, priority "urgent"):
  * likely false positives in indicator patterns (non-public IPs, broad CIDRs,
    empty-file hashes, reserved domains, optional MISP warninglists/allowlists)
  * conflicting or leaking markings (multiple TLPs, no TLP, relationship or
    contained object less restrictive than what it points to/sits in)
  * expired and stale indicators
  * relationship validity (types per STIX 2.1 spec, self-references,
    active relationships to revoked objects)

Recommendations (severity info, priority "recommendation"):
  * missing confidence, duplicate patterns/entity names, provenance
    (external references, ATT&CK IDs), label variants, short/boilerplate
    descriptions, indicator metadata, future timestamps, empty/thin reports

Input: one or more STIX bundles / TAXII 2.1 envelopes (.json or .json.gz),
files or directories (searched recursively).

Offline: the tool never uses the network. Internet sockets and DNS lookups are
disabled for the process and its workers before any dependency is imported.
Warninglists (MISP list.json or text) are read from local files only.

Performance: streaming JSON (ijson, C backend when available), checks per
object in parallel worker processes with bounded queue (constant memory),
disk-backed SQLite for all cross-object checks. Quality checks are run on the
latest version of each object.

Output (in --out-dir):
  summary.html   management summary with KPIs, quality scores, marking chart,
                 urgent fixes and recommendations
  summary.json   the same figures, machine-readable
  issues.csv     all errors and warnings, one row per finding (or .jsonl)

``stix-dq compare A B`` compares two datasets (see compare.py): compare.html,
compare-summary.json and a details file with the match status of every object.
"""

# The offline guard must run before any dependency is imported: importing the
# package (also via ``python -m stix_data_quality`` and in worker processes)
# disables internet sockets and DNS first.
from . import offline  # noqa: F401,E402  (side effect: network disabled)

__version__ = "3.6.0"
