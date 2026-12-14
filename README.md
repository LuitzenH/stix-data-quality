# stix-data-quality

[![tests](https://github.com/LuitzenH/stix-data-quality/actions/workflows/tests.yml/badge.svg)](https://github.com/LuitzenH/stix-data-quality/actions/workflows/tests.yml)

A command-line tool that checks a complete **STIX 2.1** dataset for structural validity **and** for data quality, and turns the result into a management summary plus a findings file analysts can work through.

It answers questions like:

- Is the data valid STIX 2.1 (schema, pattern grammar, hashes, IP addresses, IDs, timestamps), and which objects will strict consumers such as TAXII servers and the `stix2` library refuse?
- Does every object carry a marking, and does every SDO/SRO have a known author?
- Which indicators have no real context, because neither the indicator nor its observable is linked to malware, an actor, a campaign or a TTP?
- Which references point to objects that are not in the dataset?
- Which indicators are likely false positives, expired or stale?
- Where do markings conflict or leak, for example a TLP:GREEN relationship pointing to a TLP:RED object?
- How is the dataset split across TLP levels?
- Are countries, regions and administrative areas valid ISO 3166 values, and is the same country written in five different ways? Are CVE and ATT&CK IDs, URLs, domains and kill chain phases well-formed? Do objects have the fields analysts expect?
- Which values occur several times under different IDs: duplicates from one source, or confirmation by several sources? Which hashes are already covered by a multihash object, and which hash pairs conflict?
- Does dataset B (for example a central platform) really contain dataset A (a source that feeds it)? Which objects are missing, changed or re-created under another ID? See [Comparing two datasets](#comparing-two-datasets).

![Report overview](docs/report-overview.png)

## Features

- **Large datasets:** streaming JSON parsing (ijson with its C backend), checks in parallel worker processes with a bounded queue (memory use does not grow with file size), and cross-object checks in a disk-backed SQLite database.
- **Any number of inputs:** STIX bundles and TAXII 2.1 envelopes, `.json` or `.json.gz`, as files or directories (searched recursively).
- **Version aware:** quality checks run on the latest version of each object, so older versions do not produce noise.
- **Three outputs:** an HTML management summary (KPIs, quality score per dimension, marking chart, urgent fixes, recommendations), the same figures as JSON, and every individual finding as CSV (Excel-friendly) or JSONL (jq-friendly).
- **Fully offline:** the tool never touches the network. Internet sockets and DNS lookups are disabled inside the process before any dependency is loaded, so neither the script nor a library can send data (see [Offline by design](#offline-by-design)).
- **Standards based:** schema checks come from the OASIS STIX validator. Relationship rules use the relationship tables that ship with that validator, which encode the STIX 2.1 specification. The TLP 1.0, TLP 2.0 and PAP marking-definition IDs are taken from OASIS sources (see [References](#references)).

The [OASIS STIX validator](https://github.com/oasis-open/cti-stix-validator) answers *is this object valid STIX?*. stix-data-quality builds on it and answers *is this dataset usable?*: it adds dataset-wide checks (context, markings, references, duplicates across sources) and turns the result into a report.

## Installation

Python 3.10 or newer (tests run on 3.10 to 3.13).

```bash
git clone https://github.com/LuitzenH/stix-data-quality.git
cd stix-data-quality
python3 -m pip install .
```

This installs the `stix-dq` command and its dependencies: `ijson`, `stix2-validator`, `stix2-patterns` and `pycountry` (offline ISO 3166 data; without it the ISO location checks are skipped). For the optional [language check](#language-low-priority) install the extra: `python3 -m pip install ".[lang]"` (adds `py3langid`, which includes its model and works offline). Without installing, run it from the source tree with `PYTHONPATH=src python3 -m stix_data_quality ...`.

## Quick start

```bash
# Audit one export
stix-dq -i export.json -o report/

# A whole directory of (gzipped) TAXII downloads, checked against the curated
# selection of MISP warninglists (local clone, see the note below)
git clone --depth 1 https://github.com/MISP/misp-warninglists.git
stix-dq -i taxii-downloads/ -o report/ \
    --misp-warninglists misp-warninglists/

# Fast first pass on a very large dataset: skip the (slow) OASIS schema validation
stix-dq -i big-export.json.gz -o report/ --skip-schema
```

> **Warninglists are not downloaded.** The tool is fully offline (see [Offline by design](#offline-by-design)), so `--misp-warninglists` needs a local clone of [MISP/misp-warninglists](https://github.com/MISP/misp-warninglists): run the `git clone` above once, point the option at that directory, and `git pull` in it whenever you want newer lists. The option is optional: without it (and without `--warninglist`) the false-positive checks against warninglists (`FP_WARNINGLIST`) are skipped, and so is the unknown-TLD check unless you pass `--tld-list`. See [Warninglists](#warninglists).

Open `report/summary.html` in a browser. `report/issues.csv` holds one row per finding.

Try it on the included sample dataset:

```bash
stix-dq -i examples/sample-dataset.json -o /tmp/report \
    --warninglist examples/warninglist-example.txt
```

The result is also included in `examples/example-report/`.

## Output

| File | Content |
|---|---|
| `summary.html` | Management summary (A4 print-ready, see [PDF](#pdf)): KPI tiles, quality score per dimension, key findings, **Urgent fixes**, **Recommendations**, indicator statistics (context score, age, confidence), **marking chart**, authors, referential integrity, findings per code, dataset composition. |
| `summary.json` | The same figures, machine-readable. |
| `issues.csv` | Every finding: `severity`, `priority`, `category`, `code`, `object_id`, `object_type`, `file`, `object_index`, `path`, `message`. Semicolon separated with UTF-8 BOM, so Excel opens it directly with European settings. Use `--csv-delimiter ,` for comma-separated output, or `--issues-file issues.jsonl` for JSON Lines. |
| `audit.sqlite` | Only with `--keep-db`: all intermediate tables, for your own SQL queries. |

### Severity and priority

| Severity | Meaning |
|---|---|
| `error` | Invalid STIX or broken data. Causes exit code 1. |
| `warning` | Quality problem that should be fixed. Exit code 1 only with `--fail-on-warning`. |
| `info` | Recommendation. Never affects the exit code. |

| Priority | Meaning |
|---|---|
| `urgent` | Listed under **Urgent fixes**: likely false positives, conflicting or leaking markings, expired or stale indicators, invalid relationships. Fix these first. |
| `recommendation` | Listed under **Recommendations**: improvements that raise the value of the dataset. |
| `standard` | Structural, marking, author, context and reference checks that feed the quality score. |

### Quality per source

A scorecard per author (`created_by_ref`; for observables `x_opencti_created_by_ref`) shows which feed or connector delivers good or poor data: number of objects, marking coverage, indicators with threat context, complete objects, clean objects (no errors or urgent findings), the number of urgent findings and errors, and a score (mean of the four percentages). Observables without an author are left out, because STIX observables normally have none. The report shows the 15 largest sources; all sources are in `summary.json` under `sources`. Authors with the same name but different IDs get a short ID suffix.

![Quality per source](docs/report-sources.png)

### PDF

The HTML report is laid out for A4 when printed: colours of bars and charts are kept, table rows and charts are not split across pages, table headers repeat, and every page has a footer with page numbers. Use the *Save as PDF / print* button in the report (or the browser's print dialog) and choose *Save as PDF*. The button itself does not appear in the PDF. `examples/example-summary.pdf` shows the result.

### Charts

![Indicator context and attributes](docs/report-indicators.png)

![Consistency and completeness](docs/report-consistency.png)

### Marking chart

![Marking chart](docs/report-markings.png)

Every object in scope is counted exactly once, by its TLP level, so the chart always adds up to 100%. The segments are TLP:CLEAR/WHITE, TLP:GREEN, TLP:AMBER, TLP:AMBER+STRICT, TLP:RED, *conflicting TLP levels*, *other markings only (no TLP)* and *no marking*. A table next to the chart lists the exact marking combinations (for example `TLP:GREEN + PAP:AMBER`), and a second table counts the objects per marking definition. TLP:AMBER+STRICT is hatched so it can be told apart from TLP:RED without relying on color.

### Quality score

The report shows five dimensions, each as the percentage of applicable objects that pass:

| Dimension | Passes when |
|---|---|
| Structural validity | The object has no schema, pattern, hash, IP or ID errors. |
| Marking coverage | The object has `object_marking_refs` or `granular_markings`. |
| Known author | The SDO/SRO has a `created_by_ref` that resolves to an identity in the dataset. |
| Referential integrity | The `*_ref` / `*_refs` value points to an object in the dataset. |
| Indicators with threat context | The active indicator is linked to a threat object, directly or via its observable, or has been sighted (see [Indicator context](#indicator-context)). |
| Consistency | The object has no consistency warning (see [Consistency and completeness](#consistency-and-completeness)). |
| Completeness | The threat object has the fields analysts expect for its type. |
| Uniqueness and hash consistency | The indicator or SCO is not a same-author duplicate (`INDICATOR_DUPLICATE`, `SCO_DUPLICATE`) and has no conflicting hash pairing (`HASH_PAIRING_CONFLICT`). |

The overall score is the unweighted mean. Green ≥ 95%, amber ≥ 80%, red < 80%.

## Indicator context

An indicator is only useful when you can tell *why* it is malicious. Labels such as `malicious` or a relationship to its own observable do not answer that question, so the tool sorts every active indicator into one level:

| Level | Meaning | Finding |
|---|---|---|
| Threat context, direct | Relationship to a threat object: malware, threat-actor, intrusion-set, campaign, attack-pattern, tool, vulnerability, infrastructure or incident | – |
| Threat context, via observable | Indicator → observable (SCO or observed-data, typically `based-on`) → threat object. Exactly one hop. | – |
| Sighted | No threat relationship, but at least one sighting | – |
| Thin | Only labels and/or a meaningful description | `INDICATOR_THIN_CONTEXT` (urgent) |
| Contextless | Nothing of the above | `INDICATOR_CONTEXTLESS` |

Rules:

- Relationships to other objects (location, identity, other indicators, observables) do not count as threat context. Neither do revoked relationships or relationships to revoked threat objects.
- The observable hop covers the common OpenCTI case: an indicator `based-on` an IP address that is itself `related-to` a malware family. An indicator and observable that are only linked to each other are contextless.
- A description counts when it is at least `--min-description` characters (default 20) and does not just repeat the pattern, the name or the indicator value.
- Labels count as weak context, whatever they say.
- Report/grouping/note membership is shown in the finding, and counts as weak context only with `--count-container-refs`.

The report shows the distribution over these levels and, per indicator, how many are linked to an observable, a threat object (direct or via the observable), a sighting, labels, a meaningful description or a report.

## Consistency and completeness

| Area | Finding | Severity | Check |
|---|---|---|---|
| Locations | `LOCATION_COUNTRY_INVALID` | warning | `country` is not an ISO 3166-1 alpha-2 code (STIX 2.1: SHOULD). The finding suggests the right code for common mistakes (`UK` → `GB`, `EL` → `GR`, alpha-3 codes, country names). `XK` (Kosovo) is accepted. |
| | `LOCATION_NAME_COUNTRY_MISMATCH` | warning | The name is a country that differs from `country` (for example name *Germany*, country `FR`). Names are matched case- and accent-insensitively, including common names such as *Holland*, *South Korea*, *Russia*. |
| | `LOCATION_ADMIN_AREA_INVALID` | warning | `administrative_area` is not an ISO 3166-2 code, or not one of the country's. |
| | `LOCATION_DUPLICATE` | warning | The same country (or city within a country) in several location objects. |
| | `LOCATION_NAME_VARIANTS` | info | The same country or city written in different ways; one finding per country/city listing the spellings. |
| | `LOCATION_WRONG_FIELD` | warning | A region or country stored as `city` or `name`, with the fix: `"Asia"` as city → `"region": "asia"` (region-ov), `"Netherlands"` as city → `"country": "NL"`. OpenCTI exports regions this way; without `region` the location is not valid STIX. |
| | `LOCATION_COORDINATES_INVALID`, `LOCATION_EMPTY` | error | The STIX MUST rules for coordinates and for region/country/coordinates. Only with `--skip-schema`; otherwise the OASIS schema reports them. |
| Vocabularies | `VOCAB_VARIANT` | info | A value that is a spelling variant of an open-vocabulary value (`Ransomware` → `ransomware`, `Malicious Activity` → `malicious-activity`), for every property the OASIS validator lists (indicator, malware, tool, infrastructure, threat actor, intrusion set, report, identity sectors, location region, ...). Values outside the vocabulary are reported by the OASIS validator. |
| Indicators | `INDICATOR_OBSERVABLE_MISMATCH` | warning, urgent | The indicator's value differs from the observable it is `based-on` (same type), or its hashes do not match the File it is based on. |
| References | `EXTREF_CVE_INVALID`, `EXTREF_ATTACK_ID_INVALID`, `EXTREF_URL_INVALID` | warning | Malformed CVE ID (`CVE-YYYY-NNNN+`), malformed ATT&CK ID (`T1059.001`, `TA0001`, `S0001`, `G0001`, `M1001`, ...), URL without scheme or host. |
| | `EXTREF_DUPLICATE` | info | The same reference twice in one object. |
| | `EXTREF_SOURCE_VARIANTS` | info | The same source written in different ways (`mitre-attack`, `MITRE ATT&CK`). |
| | `VULN_CVE_REFERENCE_MISSING` | info | A vulnerability named after a CVE without a reference with `source_name: cve`. |
| Kill chains | `KILL_CHAIN_NAME_VARIANT` | warning | `MITRE ATT&CK`, `mitre attack`, `Lockheed Martin` ... instead of `mitre-attack` or `lockheed-martin-cyber-kill-chain` (the latter is a MUST in STIX 2.1). |
| | `KILL_CHAIN_PHASE_UNKNOWN` | info | Phase that does not exist in `mitre-attack` (Enterprise ATT&CK v20.1 tactics plus names of earlier versions such as `defense-evasion`) or in the Lockheed Martin kill chain. |
| | `KILL_CHAIN_FORMAT` | info | Phase not in lower case with hyphens. Only with `--skip-schema`; otherwise the OASIS validator reports it. |
| Observable values | `OBSERVABLE_DOMAIN_INVALID`, `OBSERVABLE_EMAIL_INVALID`, `OBSERVABLE_URL_INVALID`, `OBSERVABLE_ASN_INVALID` | warning | Syntax of domain names, e-mail addresses, URLs (in SCOs and in indicator patterns) and AS numbers. |
| URL spelling | `URL_EDGE_CHARACTER` | warning, urgent | A URL (`url:value` in an SCO or pattern, or an external reference URL) that starts with whitespace or one of `\| " ' \\ < > ` { } ^`, or ends with whitespace: a leftover from HTML, JSON, CSV or a log line, so the value never matches as written. |
| | `URL_SCHEME_MALFORMED` | warning | Doubled scheme (`https://https://`, `http://http://`) or a misspelled one (`http.//`, `https.//`, `http:/`, `http//`). Replaces the generic "not a valid URL" message for these values. |
| | `URL_NOT_PERCENT_ENCODED` | warning | `< > " \\ ` { } ^` or whitespace in the path, query or fragment; RFC 3986 requires them percent-encoded. An apostrophe is a valid URL character and is never reported. |
| | `URL_PIPE_CHARACTER` | info | `\|` in the path or query. Not allowed unencoded either, but common in tracking and analytics URLs, so informational only. |
| | `URL_DEFANGED` | warning | `hxxp://`, `[.]`, `(.)`, `[:]` ... in `url:value`: a defanged value never matches traffic. Not reported for SCOs with `defanged: true`. |
| Pattern paths | `PATTERN_OBJECT_TYPE_UNKNOWN` | warning | Object type in a pattern that is not a STIX 2.1 cyber-observable, such as `hostname`, `user-agent`, `phone-number` or `text`; the finding names the STIX way where there is one (`hostname` → `domain-name:value`). stix2-patterns and the OASIS validator do not check this. |
| | `PATTERN_PROPERTY_UNKNOWN` | warning | Property or extension that the type does not have in STIX 2.1 (`url:valeu`, `file:nmae`, `network-traffic:dst_ref.valeu`, `file:extensions.'tcp-ext'`), with a "did you mean" hint. References (`dst_ref`, `to_refs[*]`, ...) are followed to the types they may point to; dictionaries such as `hashes` and `request_header` are not checked further. Not an error: STIX does not forbid it, but the comparison never matches standard data. |
| | `PATTERN_CUSTOM_PATH` | info | Custom object type (`x-...`), property (`x_...`) or extension (`extension-definition--...`, `x-...`). |
| | `OBSERVABLE_TLD_UNKNOWN` | warning | Top-level domain that does not exist. Needs a TLD list: `--tld-list`, or automatically the MISP `tlds` list with `--misp-warninglists`. Reserved names (`.test`, `.local`, ...) are reported as false positives instead. |
| Completeness | `INCOMPLETE_OBJECT` | info | Missing fields per type: threat actor (types, aliases, description), intrusion set (aliases, description), malware, tool and infrastructure (types, description), campaign (description, first_seen), attack pattern (description, kill chain phases), identity (identity_class; sectors for organisations), report, vulnerability, course of action and incident (description). |
| Identities | `DUPLICATE_ENTITY_NAME` | info | Now also for identities with the same name. |

The report shows completeness per object type with a bar, the consistency findings per kind, and how many locations and distinct countries the dataset contains.

## Language (low priority)

Descriptions, notes, opinions and other prose are expected in English (change with `--language nl`, any ISO 639-1 code). Texts in another language are reported with **low priority**: severity info, never part of the quality score, and shown in the last section of the report, below everything that matters more.

| Code | Check |
|---|---|
| `LANGUAGE_NOT_PREFERRED` | A text in another language. Checked on every object type (SDOs, SROs, SCOs, marking and extension definitions): `description`, note `content`/`abstract`, opinion `explanation`, campaign `objective`, `goals` (per item), identity `contact_information`, external reference `description`, marking `definition.statement`, and every string in custom properties (`x_...` or without prefix) and in property extensions (`extensions.extension-definition--...`). The path says where, e.g. `goals[1]` or `x_example.summary.text`. The message names the language and the `lang` property, never the text itself. |
| `LANGUAGE_TAG_MISMATCH` | `lang` says English, but the text is another language. |

How it decides:

- Detection uses [py3langid](https://pypi.org/project/py3langid/) (BSD-3-Clause), a deterministic n-gram classifier for about 100 languages whose model ships inside the package. It is an optional extra (`pip install ".[lang]"`); without it the check is skipped and the report says so. It runs with the network disabled like the rest of the tool: nothing is downloaded, ever.
- Before detection, URLs (also defanged), e-mail addresses, IP addresses, hashes, STIX IDs, CVE and ATT&CK IDs, file paths and code are removed. A text needs at least 40 letters and 6 words (15 letters in a non-Latin script such as Chinese or Cyrillic), so names, aliases and short labels are never judged.
- A text only counts as another language when the classifier is confident it is *not* English (probability of English below 10% and of the other language at least 50%). Mixed texts, for example English with a Dutch quote, are left alone. Non-Latin text where the exact language is unsure is reported as an unidentified language with the best guess.
- Objects with `lang: "zxx"` (no linguistic content) and `language-content` objects (which hold translations on purpose) are skipped. Only the latest version of an object counts.
- Not checked: names and aliases, vocabularies and enums, addresses, ids, hashes and references, and observed values (SCO properties such as an e-mail body or subject, and the predefined SCO extensions such as `archive-ext`), which are evidence rather than the producer's text. Custom values are followed 6 levels deep, at most 200 texts per object.
- `--no-language-check` switches it off. On 50,000 objects with long descriptions it adds about 5 seconds with two workers; identical texts are classified once.

## Report charts

- **Quality by dimension** and **Key findings**: a bar per item; for key findings the bar shows the share of the objects the finding applies to.
- **Donut charts** for distributions that add up to 100%: indicator context levels, markings, authors (SDOs/SROs), missing references by object type, and object types in the dataset. The seven largest categories get their own colour, the rest is grouped as *Other*; *no author* and *author not in dataset* always get their own slice. Every donut has a legend with counts and percentages, and a tooltip per slice.
- **Bars** where categories overlap (indicator attributes: one indicator can have several) or for ranked lists (most referenced missing objects).

Colours follow a colour-blind-validated categorical palette in a fixed order; TLP colours follow TLP, and TLP:AMBER+STRICT is hatched.

## Overlap, duplicates and multihash

CTI exports often contain the same value several times: as separate indicators or observables with different IDs, or as a single hash next to an object that already holds the same hash in a multihash. The tool separates the cases that need fixing from the ones that carry information.

**Same value under different IDs.** Indicators are compared on a normalised key: for patterns with exactly one `=` comparison, IP addresses in canonical form, domains and e-mail addresses in lower case without a trailing dot, hashes in lower case with normalised algorithm names (`SHA256`, `SHA-256` and `'SHA-256'` are the same) and URL scheme/host in lower case. Patterns with more than one comparison, operators or qualifiers only match when they are identical apart from whitespace. SCOs are compared on their ID-contributing properties. Revoked objects are skipped; several versions of one ID are not counted (that is `VERSION_CONFLICT` / `DUPLICATE_OBJECT`).

| Case | Finding | Severity |
|---|---|---|
| Same value, same author, different IDs (indicator) | `INDICATOR_DUPLICATE` | warning, urgent |
| Same ID-contributing properties, same author, different IDs (SCO) | `SCO_DUPLICATE` | warning, urgent |
| Same value from different authors | `VALUE_MULTIPLE_SOURCES` | info: confirmation, no fix needed |
| SCO ID is not the UUIDv5 of its ID-contributing properties | `SCO_ID_NOT_DETERMINISTIC` | warning |

The author is `created_by_ref`; for SCOs `x_opencti_created_by_ref` is used when present. Objects without an author form one group. The report lists the values reported by the most sources.

Deterministic SCO IDs follow STIX 2.1 section 2.9: UUIDv5 in namespace `00abedb4-aa42-466c-9c01-fed23315a9b7` over the RFC 8785 canonical JSON of the ID-contributing properties, with one hash for `hashes` (MD5, SHA-1, SHA-256, SHA-512, in that order). The property lists and the result match the OASIS `stix2` library (checked for 18 SCO types and variants).

**Multihash.** A multihash is an indicator whose pattern only contains `file:hashes.*` equality comparisons joined by `OR` (parsed with `stix2-patterns`, not with regular expressions; `AND`, `FOLLOWEDBY` and qualifiers do not count), or a File SCO with several hashes.

| Case | Finding | Severity |
|---|---|---|
| The hashes of an indicator (or File SCO) are a subset of those of a multihash indicator (or File SCO) with another ID | `HASH_COVERED_BY_MULTIHASH` | info, recommendation: **merge**, do not just delete. The finding says whether the two differ in author, markings, `valid_from`/`valid_until` or relationships, because deleting would lose that context. |
| The same hash is paired with different values of another algorithm in different objects (for example one MD5 with two SHA-256 values) | `HASH_PAIRING_CONFLICT` | warning, urgent: hashes of different files have been merged |

Indicators are compared with indicators and File SCOs with File SCOs: an indicator next to the File observable it is based on is the normal structure, not redundancy. Conflict checks use cryptographic hashes only (MD5, SHA-1, SHA-2, SHA-3), not SSDEEP or TLSH.

## Comparing two datasets

`stix-dq compare A B` checks whether the objects of dataset A are present in dataset B, for example whether a central platform holds everything a source delivered. A and B are bundles, envelopes or directories, like `--input`.

```bash
# optional: audit both datasets first, so the report can compare their quality
stix-dq -i source1-export.json -o report-a/
stix-dq -i platform-export.json -o report-b/

stix-dq compare source1-export.json platform-export.json -o compare-report/ \
    --name-a "Source 1" --name-b "Central platform" \
    --summary-a report-a/summary.json --summary-b report-b/summary.json
```

`--summary-a` and `--summary-b` are **inputs**, not outputs: the `summary.json` files of an earlier audit run on each dataset (the first two commands above). `stix-dq compare` does not run the audit itself; without them the report simply leaves out the quality comparison. A path that does not exist, or a file that is not an audit `summary.json` (for example a `compare-summary.json`), stops the command before the comparison starts, with exit code `2`.

Objects are compared on the latest version of each object, in three layers. An object of A leaves at the first layer that finds a match:

| Layer | Match | Status |
|---|---|---|
| 1 | Same STIX ID, identical content (property order and the order of `labels` are ignored) | `identical` |
| 2 | Same STIX ID, different content: which side is newer (`modified`), which properties differ. The same `modified` with different content is flagged, because a changed object needs a new version | `different` |
| 3 | Other ID, same content key: SCOs on their normalised value (domain, IP, URL, e-mail, MAC), any cryptographic file hash, or the ID-contributing properties of the deterministic ID; indicators on their normalised pattern (the same rules as the overlap check); other objects on type + name (case and whitespace ignored). Relationships and sightings match by ID only | `matched_on_content`, or `ambiguous` when there is more than one candidate |
| – | No match | `only_in_a`, `only_in_b` |

| File | Content |
|---|---|
| `compare.html` | Report (A4 print-ready, offline): executive summary with a verdict, KPI tiles, Venn diagram with areas proportional to the counts, overlap per object type, what differs, the match layers, the quality of both runs side by side (with `--summary-a`/`--summary-b`; a warning when the runs used different settings or tool versions), and **one example per finding** so the report stays short for any dataset size. |
| `compare-summary.json` | The same figures, machine-readable. |
| `compare-details.csv` | One row per object with its status, layer, both IDs and `modified` values, newer side, differing properties and match key (`--details compare-details.jsonl` for JSONL). |

An example made from the synthetic test pair is in `examples/example-compare-report/`.

`--fail-if-missing` exits with code 1 when objects of A are missing in B (for use in a pipeline). Both datasets get the [input check](#input-check) before either is read; a bad file exits with code `2`. On a 2-core machine two datasets of 100,000 objects take about 12 s when the IDs match and about 55 s when no ID matches, because then every indicator pattern has to be parsed for layer 3. Memory use stays constant: everything is kept in a temporary SQLite database (`--workdir`).

## Checks

### Structure (standard)

| Code | Severity | Check |
|---|---|---|
| `STIX_SCHEMA`, `STIX_BEST_PRACTICE` | error / warning | OASIS `stix2-validator` (skip with `--skip-schema`). All validator checks run; validator warnings that this tool checks more precisely are not repeated (see below). |
| `VALIDATOR_CHECK_FAILED` | warning | A best-practice check of the validator crashed on the object (for example `"country": 5`). The object is validated again with the MUST rules only, so the real schema error is reported as `STIX_SCHEMA`. `SCHEMA_VALIDATOR_EXCEPTION` (error) remains for the case where that also fails. |
| `STIX_PATTERN` | error | STIX pattern grammar (`stix2-patterns`) |
| `HASH_FORMAT`, `HASH_SSDEEP`, `HASH_TLSH`, ... | error | Hash length and characters per algorithm, also inside patterns |
| `IPV4_INVALID`, `IPV6_INVALID`, `MAC_INVALID` | error | Address syntax, also inside patterns |
| `ID_FORMAT`, `ID_TYPE_MISMATCH`, `UUID_VERSION` | error | `type--UUID`, prefix matches type, UUID v4/v5 |
| `TIMESTAMP_FORMAT`, `TIMESTAMP_ORDER` | error | STIX timestamp format and validity periods, with the same rules as the `stix2` library and the OASIS validator: relationship `stop_time` **later than** `start_time`; indicator `valid_until` **later than** `valid_from`; `last_seen` ≥ `first_seen` (sighting, campaign, infrastructure, intrusion set, malware, threat actor); observed-data `last_observed` ≥ `first_observed`; network-traffic `end` ≥ `start`; `modified` ≥ `created` |
| `NETWORK_TRAFFIC_ACTIVE_END` | error | network-traffic with `is_active: true` and an `end` |
| `REFERENCE_TO_INVALID_OBJECT` | warning | Reference to an object with STIX errors. Strict consumers (OpenTAXII, the `stix2` library, other TAXII servers) refuse that object, so the reference would point to nothing — for example a note on a location that is not valid STIX. The key findings show how many objects strict consumers will refuse and how many objects reference them. |
| `VERSION_CONFLICT`, `DUPLICATE_OBJECT`, `SCO_CONTENT_DIFFERS` | error / warning | Same `id` + `modified` with different content, exact duplicates |
| `ROOT_TYPE`, `BUNDLE_ID`, `INPUT_ERROR` | error | Bundle/envelope structure, unreadable files |

### Core quality (standard)

| Code | Severity | Check |
|---|---|---|
| `MARKING_MISSING` | warning | Object without `object_marking_refs` / `granular_markings` (scope: `--marking-scope`) |
| `MARKING_UNRESOLVED` | warning | Marking reference not in the dataset and not a predefined TLP/PAP marking |
| `AUTHOR_MISSING`, `AUTHOR_UNRESOLVED`, `AUTHOR_NOT_IDENTITY` | warning | SDO/SRO without a resolvable author identity |
| `INDICATOR_CONTEXTLESS` | warning | Active indicator without threat relationship, sighting, labels or meaningful description (see [Indicator context](#indicator-context)) |
| `REFERENCE_MISSING`, `RELATIONSHIP_DANGLING` | warning (error with `--complete-dataset`) | References to objects that are not in the dataset |

### Urgent fixes (warning, priority `urgent`)

| Code | Check |
|---|---|
| `FP_NON_PUBLIC_IP` | Indicator pattern matches a private, loopback, link-local, multicast, reserved, documentation or otherwise non-global IP range |
| `FP_BROAD_CIDR` | CIDR broader than /16 (IPv4) or /32 (IPv6) |
| `FP_EMPTY_FILE_HASH` | MD5/SHA-1/SHA-256/SHA-512 of an empty file |
| `FP_RESERVED_DOMAIN` | Special-use names: `localhost`, `example.com/.net/.org`, `.test`, `.example`, `.invalid`, `.localhost`, `.local` (RFC 2606, 6761, 6762), also as the host of a URL (`http://localhost:8080/`) |
| `URL_EDGE_CHARACTER` | URL that starts with whitespace or a stray character, or ends with whitespace (see URL spelling) |
| `FP_WARNINGLIST` | Value on a warninglist (`--warninglist`, `--misp-warninglists`); the finding names the list |
| `MARKING_MULTIPLE_TLP` | Object carries more than one TLP level |
| `MARKING_NO_TLP` | Object has markings, but none of them is TLP (for example only PAP or a statement) |
| `MARKING_RELATIONSHIP_LEAK` | Relationship has a less restrictive TLP than its source or target |
| `MARKING_TLP_VERSION_MIX` *(recommendation)* | Object with a TLP 1.0 marking in a dataset that also uses TLP 2.0. The finding names the TLP 2.0 equivalent (TLP:WHITE becomes TLP:CLEAR; for TLP:AMBER choose AMBER or AMBER+STRICT). TLP versions are recognised by the OASIS marking-definition IDs, `definition_type: tlp` (1.0), the TLP 2.0 extension, and names that exist in only one version. The marking section always shows how many objects use each version. |
| `MARKING_CONTAINER_MISMATCH` | Indicator, observable, relationship, sighting, note, observed-data, incident or infrastructure is less restrictive than the report/grouping it sits in |
| `INDICATOR_EXPIRED` | `valid_until` has passed, but the indicator is not revoked |
| `INDICATOR_STALE` | No `valid_until` and not modified for `--stale-days` (default 365) |
| `INDICATOR_THIN_CONTEXT` | Indicator with only labels and/or a description: not linked to a threat object (directly or via its observable) and never sighted |
| `RELATIONSHIP_TYPE_UNEXPECTED` | Relationship type not defined in STIX 2.1 for this source/target type (same table as the OASIS validator; `derived-from`, `duplicate-of` and `related-to` are always allowed). `indicator based-on <observable>` is accepted by default, see `--strict-relationships` |
| `RELATIONSHIP_SELF` | Relationship from an object to itself |
| `RELATIONSHIP_TO_REVOKED` | Active relationship or sighting pointing to a revoked object |

### Recommendations (info, priority `recommendation`)

| Code | Check |
|---|---|
| `CONFIDENCE_MISSING` | Indicator or relationship without `confidence` |
| `DUPLICATE_ENTITY_NAME` | Same name/alias (case-insensitive) on several malware, threat-actor, intrusion-set, tool, campaign, attack-pattern, vulnerability or infrastructure objects |
| `EXTERNAL_REFERENCES_MISSING` | Report, indicator or vulnerability without `external_references` |
| `ATTACK_ID_MISSING` | Attack pattern without a MITRE ATT&CK `external_id` |
| `LABEL_VARIANTS` | Same label in different spellings (`C2`, `c2`, `C-2`) |
| `DESCRIPTION_TOO_SHORT` | Description shorter than `--min-description` (default 20) characters |
| `DESCRIPTION_BOILERPLATE` | Identical description on `--boilerplate-min` (default 25) or more objects |
| `INDICATOR_NO_TYPES`, `INDICATOR_NO_KILL_CHAIN` | Indicator without `indicator_types` / `kill_chain_phases` |
| `TIMESTAMP_FUTURE` | `created` or `modified` more than one day in the future |
| `REPORT_EMPTY` | Report/grouping without `object_refs` |
| `REPORT_OBSERVABLES_ONLY` | Report/grouping that only contains observables, no threat context |

Each finding in the report comes with concrete advice on how to fix it.

## Options

| Option | Default | Description |
|---|---|---|
| `-i`, `--input` | (required) | One or more files or directories (`.json`, `.json.gz`) |
| `-o`, `--out-dir` | `stix-quality-report` | Output directory |
| `--issues-file` | `issues.csv` | Findings file; `.csv` or `.jsonl` |
| `--csv-delimiter` | `;` | CSV delimiter |
| `-w`, `--workers` | number of CPUs | Parallel worker processes |
| `--batch-size` | `500` | Objects per batch sent to a worker |
| `--skip-schema` | off | Skip OASIS schema validation (much faster; all other checks still run) |
| `--marking-scope` | `all` | `all` (SDOs, SROs, SCOs) or `sdo-sro` |
| `--count-container-refs` | off | Count report/grouping/note membership as weak context for indicators (thin instead of contextless; never threat context) |
| `--strict-relationships` | off | Also flag `indicator based-on <observable>`: STIX 2.1 only defines `based-on` → `observed-data`, but OpenCTI and other platforms link indicators to SCOs |
| `--complete-dataset` | off | Treat missing references as errors |
| `--warninglist` | none | Warninglist file or directory (MISP `list.json` or plain text); repeatable |
| `--misp-warninglists` | none | Local `misp-warninglists` checkout; loads the curated selection (see [Warninglists](#warninglists)) |
| `--tld-list` | from `--misp-warninglists` | List of valid top-level domains (text or MISP `list.json`) for `OBSERVABLE_TLD_UNKNOWN` |
| `--stale-days` | `365` | Days without update before an indicator without `valid_until` is stale |
| `--min-description` | `20` | Minimum description length |
| `--boilerplate-min` | `25` | Number of objects sharing one description before it counts as boilerplate |
| `--max-issues-per-code` | `0` (all) | Limit rows per code in the findings file; totals stay complete |
| `--language` | `en` | Preferred language of prose (see [Language](#language-low-priority)) |
| `--no-language-check` | off | Skip the language check |
| `--workdir` | system temp | Location of the temporary SQLite database |
| `--keep-db` | off | Keep `audit.sqlite` in the output directory |
| `--allow-partial` | off | Write the report even when an input is damaged part-way (marked incomplete, exit code 2) |
| `--fail-on-warning` | off | Exit code 1 when there are warnings |
| `--progress-every` | `50000` | Progress log interval (0 = off) |
| `-q`, `--quiet` | off | No progress messages |
| `--show-paths` | off | Show full file paths in logs, reports and errors (default: file names only) |
| `--debug` | off | Show a full Python traceback on errors (contains full paths) |

Exit codes: `0` no errors, `1` errors found (or warnings with `--fail-on-warning`), `2` the input cannot be processed (see [Input check](#input-check)) or a path given with `--misp-warninglists`, `--warninglist`, `--tld-list` or `--workdir` does not exist (relative paths are taken from the directory you run `stix-dq` in).

### Input check

Before anything is processed, every input file gets a quick format check that reads only up to its first object, so it costs the same for a small file and a 10 GB export. A file named on the command line that is not a STIX 2.1 bundle or TAXII 2.1 envelope stops the run with exit code `2` and one line per file, for example:

```
Error: incorrect file format, expected a STIX 2.1 bundle or TAXII 2.1 envelope (.json or .json.gz):
  export.json: not valid JSON
  objects.json: a JSON array, not a STIX bundle or TAXII envelope (expected an object with an 'objects' array)
```

Recognised problems: empty file, not valid JSON (also inside `.json.gz`), damaged gzip, a JSON array or single value, a single STIX object instead of a bundle, JSON without an `objects` list, and an `objects` list without STIX objects. Only file names are shown, never paths or file content.

- A bundle or envelope **without objects** is valid STIX, so it is a warning and the run goes on with the other files. When every input is empty there is nothing to audit, which is an error (exit code `2`). `stix-dq compare` accepts an empty dataset (warning), so that everything of the other side shows as missing.
- Files found while **searching a directory** that are not STIX (a manifest, an earlier `summary.json`) are skipped with a warning; the run stops only when no usable file is left.
- **Damage further into a file** (a truncated download, a missing comma, two bundles glued together with a comma) is found while the file is read. The run then stops with exit code `2` and **writes no report**, because the figures would silently miss everything after the damage. The message gives the file name and the exact line and column (the file is read once more with a slower parser to find it, only in that case and only for the first 2 GiB), never file content:

  ```
  Error: damaged input, the results would be incomplete, so no report was written:
    Cannot (fully) process merged.json: not valid JSON: unexpected ',' at line 58,964, column 4: several JSON documents (bundles) separated by a comma, ...
  ```

  `--allow-partial` writes the report anyway, using the objects before the damage; the report and the console say **INCOMPLETE** and the exit code is still `2`.
- **Several bundles in one file:** bundles separated only by whitespace or newlines (concatenated JSON, one bundle per line) are read one after the other. Bundles separated by commas are not valid JSON (`jq` stops there too); remove the commas, or give the bundles as separate files (`-i a.json b.json`).

## Working with the OASIS validator

- **No validator check is switched off.** In `stix2-validator` 3.3 and earlier, disabling any check silently skips nine others as well (103 `uuid-check`, the extension checks 305/306 and six vocabularies). stix-data-quality therefore runs all checks and filters afterwards.
- **No duplicates.** These validator warnings are dropped because a check of this tool reports the same problem with a concrete fix:

  | Validator | Replaced by |
  |---|---|
  | 202 `relationship-types` | `RELATIONSHIP_TYPE_UNEXPECTED` (accepts `indicator based-on <observable>`, see `--strict-relationships`) |
  | 277 `countries` (shown as {201} up to validator 3.3), 278 `administrative-area` | `LOCATION_COUNTRY_INVALID`, `LOCATION_ADMIN_AREA_INVALID` (only when pycountry is installed) |
  | 103 `uuid-check` for observables with ID contributing properties | `SCO_ID_NOT_DETERMINISTIC` (expected deterministic ID) |
  | 121 `kill-chain-names` for spelling variants of known kill chains | `KILL_CHAIN_NAME_VARIANT` (the correct name) |

- **Validator bugs reported upstream:** oasis-open/cti-stix-validator #260, #261 (crashes, worked around with the MUST-only fallback above) and #266 (`--disable` skips other checks, worked around by never disabling a check). Fixes: #263, #264, #267.

## Warninglists

Warninglists flag indicators that are probably false positives (`FP_WARNINGLIST`). The tool **never downloads** them: you provide local files, so you decide which version is used and when it is updated.

### MISP warninglists, curated selection (recommended)

```bash
git clone --depth 1 https://github.com/MISP/misp-warninglists.git
stix-dq -i export/ -o report/ --misp-warninglists misp-warninglists/
```

`--misp-warninglists` loads only the lists whose values are (almost) never a real indicator:

| Group | Lists |
|---|---|
| Public DNS resolvers | `public-dns-v4`, `public-dns-v6`, `public-dns-hostname` |
| Special-use ranges and names | `rfc1918`, `rfc3849`, `rfc5735`, `rfc6598`, `rfc6761`, `ipv6-linklocal`, `multicast` |
| Benign hashes | `empty-hashes`, `common-ioc-false-positive`, `ti-falsepositives`, `nioc-filehash`, `windows-binary-hashes`, `eicar.com`, `mozilla-CA`, `mozilla-IntermediateCA` |
| Infrastructure noise | `crl-hostname`, `crl-ip`, `automated-malware-analysis`, `captive-portals`, `sinkholes`, `umbrella-blockpage-*`, `shadowserver`, all `*-scanning` / `*-scanner` research-scanner lists |
| Vendor domains | `google`, `microsoft`, `microsoft-office365`, `microsoft-win10-connection-endpoints`, `microsoft-win11-connection-endpoints`, `apple-domains` |
| Bare TLDs | `second-level-tlds`, `tlds` (catches an indicator that is just `co.uk` or `com`) |

Lists missing from your checkout are reported and skipped. With the December 2026 repository this selection is 124 lists and loads in about a second.

### Lists to use with care

MISP warninglists are *warnings*, not allowlists. Several lists describe infrastructure that attackers use a lot; a match there does not mean the indicator is benign:

- cloud, hosting and CDN ranges (`amazon-aws`, `microsoft-azure`, `google-gcp`, `datacenter-ipv4`, `digitalocean`, `hetzner`, `ovh-cluster`, `cloudflare`, `akamai`, ...);
- anonymisation services (`tor-exit-nodes`, `vpn-ipv4`, `vpn-ipv6`, `icloud-private-relay`, `google-vpn`);
- abused services (`dynamic-dns`, `url-shortener`, `github`, `lots-project`, `public-ipfs-gateways`, `disposable-email`, `personal-email-domains`, `parking-domain`, `security-provider-blogpost`, ...);
- large top-site lists (`tranco`, `cisco_top1m`, `cloudflare-top1m`, ...). Even the small ones (`tranco10k`) contain hosting platforms such as GitHub, so every subdomain on them would match.

You can still load them explicitly with `--warninglist`; the tool then prints a warning listing the risky lists you loaded.

### Your own lists

`--warninglist` takes a file or a directory and can be repeated:

- **MISP `list.json`**: the list type is honoured: `cidr` (address/range), `hostname` (domain and its subdomains), `string` (exact value), `substring` (value contains the entry) and `regex`.
- **Plain text**: one value per line, `#` starts a comment. IPs and CIDRs match as ranges, hashes match exactly, anything else matches as a hostname including subdomains.
- **Directory**: every `list.json` and `*.txt` below it.

Every finding names the list that matched, for example `IP 8.8.8.8 is on warninglist 'public-dns-v4'`. What gets checked: IP addresses and ranges, domains (also the host part of URLs and e-mail addresses), the full URL/e-mail value (for `string`, `substring` and `regex` lists) and file hashes in STIX patterns.

## Offline by design

CTI datasets are often sensitive, so the tool is built to work without any network access:

- the script uses no network functionality: no update checks, no telemetry, no downloads;
- before any dependency is imported, the script disables internet sockets (IPv4/IPv6) and DNS resolution (`create_connection`, `getaddrinfo`, `gethostbyname`, ...) inside its own process and its worker processes. Any attempt raises `NetworkDisabledError` instead of sending traffic. Local pipes and Unix sockets used by the worker pool keep working;
- the optional language check uses a model that is part of the installed package; it is never downloaded at run time;
- the HTML report is self-contained: no CDNs, web fonts or external images (the chart is inline SVG).

Output also avoids revealing where and by whom it was produced: logs, reports, the findings file and error messages show file names only (relative to the input directory), never full paths that contain user, host or directory names. Errors are reported as one line without a Python traceback. Use `--show-paths` or `--debug` when you need the full details locally.

Verified with `strace` during a full run (schema validation, two workers, 124 warninglists): zero `socket`, `connect` or `sendto` system calls. The test suite checks the guard as well (`test_network_is_disabled`). Only `pip install` needs the network, once.

## Performance

Measured on a 2-core machine with a synthetic dataset of 200,000 objects (gzipped bundle):

| Mode | Time |
|---|---|
| `--skip-schema` | ~49 s (including ~660,000 findings) |
| with OASIS schema validation | ~4.5 min |

The overlap and multihash checks add about 9% (4 s) on this dataset, the consistency and completeness checks about 7% (3.6 s). On a hash-heavy dataset of 125,000 objects (50,000 File SCOs with three hashes, 75,000 hash indicators) the hash checks take about 7 s.

The OASIS schema validator is by far the slowest step, and it scales with the number of cores (`--workers`). A practical approach for very large datasets: run with `--skip-schema` first, then run the full validation overnight. Memory use stays constant, because objects are streamed and the cross-object index lives on disk. The temporary database can become several times larger than the uncompressed input: in the test above, 96 MB of JSON produced a 650 MB database, mostly because of the ~660,000 findings. Use `--workdir` to place it on a disk with enough free space; it is deleted after the run unless you use `--keep-db`.

On large datasets, recommendations such as `CONFIDENCE_MISSING` can produce hundreds of thousands of rows (124 MB of CSV in the test above). Use `--max-issues-per-code` to keep the findings file manageable; the totals in the summary stay complete.

## Tests

```bash
python3 -m pip install -e ".[test]"
python3 -m pytest -q
```

`tests/generate_datasets.py` creates synthetic datasets: a basic one with structural and core quality defects, one with exactly one trigger per urgent/recommendation check, a pair A/B with one case per `stix-dq compare` outcome, and a large one for performance testing:

```bash
python3 tests/generate_datasets.py large /tmp/large.json.gz 200000
python3 tests/generate_datasets.py compare /tmp/a.json /tmp/b.json
```

The test data uses *LH Networks B.V.* as its author identity. All indicator values, domains and URLs in the test data are fictional (`example.nl` and similar); the IP addresses are public-looking on purpose, because documentation ranges are reported as non-public.

## Limitations

- Only STIX 2.1 is supported.
- False-positive checks look at literal values in STIX patterns (`=`, `IN`, `ISSUBSET`). Sigma, YARA, Snort and other pattern types are not parsed.
- TLP levels are derived from `object_marking_refs`. Granular markings count for marking coverage, but not for the TLP chart and TLP checks.
- Missing references are expected when you audit a partial export (one TAXII collection, no `--all-versions`). They are warnings by default for that reason.

## References

- STIX 2.1 specification (OASIS Standard), including TLP 1.0 marking definitions in section 7.2.1.4: <https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html>
- TLP 2.0 and PAP marking-definition extensions: <https://github.com/oasis-open/cti-stix-common-objects/tree/main/extension-definition-specifications>
- OASIS STIX validator: <https://github.com/oasis-open/cti-stix-validator>
- STIX pattern validator: <https://github.com/oasis-open/cti-pattern-validator>
- MISP warninglists: <https://github.com/MISP/misp-warninglists>

## Project layout

```
src/stix_data_quality/
  offline.py       offline guard (runs before any dependency is imported)
  deps.py          third-party imports with a clear error when missing
  constants.py     STIX type sets, predefined markings, TLP helpers
  codes.py         finding codes: category, severity, priority, advice
  patterns.py      STIX pattern validation and analysis in a single parse
  objects.py       per-object structural checks
  warninglists.py  warninglists and false-positive checks
  overlap.py       duplicates, deterministic SCO IDs, multihash checks
  consistency.py   locations, vocabularies, references, kill chains, completeness
  urls.py          how URLs are written (stray characters, schemes, encoding, defanging)
  pattern_paths.py object paths in patterns against the STIX 2.1 observables
  worker.py        per-object checks for one batch (runs in worker processes)
  inputs.py        input discovery and streaming, OPSEC-safe file names
  store.py         disk-backed SQLite store
  dataset.py       dataset-wide checks: context, markings, references, urgent fixes
  summary.py       statistics and quality dimensions (summary.json)
  report.py        HTML report and findings file
  compare.py       stix-dq compare: matching two datasets, compare-summary.json, details file
  compare_report.py HTML report of stix-dq compare
  cli.py           command line interface (stix-dq, stix-dq compare)
tests/             end-to-end tests and the synthetic dataset generator
tools/             helper scripts, e.g. compare_summaries.py
examples/          sample datasets and an example report
```

To compare two runs (for example before and after a fix, or two versions of the tool), `tools/compare_summaries.py old/summary.json new/summary.json` prints the settings, totals and counts per finding code that differ. The output contains no object IDs, values or paths.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

BSD 3-Clause, see [LICENSE](LICENSE). This is the license of the OASIS STIX validator and other OASIS CTI Open Repositories. Copyright © 2026 [LH Networks B.V.](https://www.lhnetworks.nl).
