# Changelog

## 3.7.0 - unreleased

- Test and example data: fictional domains and URLs (`example.nl`) instead of
  `lhnetworks.nl` as indicator and observable values, and fictional CVE ids
  (`CVE-2099-...`); deterministic SCO ids in the samples recomputed for the new values.
  The author identity stays *LH Networks B.V.*, now with `https://www.lhnetworks.nl`.
  Regression on the sample datasets (tools/compare_summaries.py): unchanged.
- README and pyproject.toml link to https://www.lhnetworks.nl.
- Language check covers all prose in a STIX file, on every object type: besides
  descriptions, note content/abstract, opinion explanations and external reference
  descriptions it now checks `campaign.objective`, `goals` of intrusion sets and threat
  actors (per item, e.g. `goals[1]`), identity `contact_information`, the `statement` of
  statement marking definitions, extension-definition descriptions, and every string in
  custom properties (`x_...`, and properties of a toplevel-property-extension without
  prefix) and in property extensions (`extensions.extension-definition--...`), also on
  SCOs. Nested values are followed up to 6 levels; at most 200 texts per object.
- Not checked, on purpose: names and aliases (too short), vocabularies and enums (the
  `opinion` enum is no longer in the list), addresses, `*_ref(s)`, ids and hashes, and
  observed values: SCO properties such as an e-mail body or subject and the predefined SCO
  extensions (`archive-ext` comment, ...) are evidence, not the producer's text.
  `language-content` stays skipped, `lang: zxx` still switches the check off per object.
- A test keeps the list of STIX 2.1 property names in line with the OASIS schemas, so
  only custom properties are walked as free text.
- Regression against 3.6.0 (tools/compare_summaries.py): sample dataset and a generated
  50,000-object dataset unchanged; scores unchanged; run time +2% on 50,000 objects.

## 3.6.0 - 2026-12-16

- URL spelling, for `url:value` in observables and indicator patterns and for external
  reference URLs: `URL_EDGE_CHARACTER` (urgent warning: starts with whitespace or one of
  `| " ' \\ < > ` { } ^`, or ends with whitespace), `URL_SCHEME_MALFORMED` (doubled scheme
  such as `https://https://`, or `http.//`, `https.//`, `http:/`), `URL_NOT_PERCENT_ENCODED`
  (`< > " \\ ` { } ^` or whitespace in the path or query), `URL_PIPE_CHARACTER` (info) and
  `URL_DEFANGED` (`hxxp`, `[.]` ...; not for SCOs with `defanged: true`). An apostrophe is a
  valid URL character and is not reported. These replace the generic, sometimes misleading
  `OBSERVABLE_URL_INVALID`/`EXTREF_URL_INVALID` message for the same value.
- `localhost` (also as a URL host, e.g. `http://localhost:8080/`) is treated as a reserved
  name: `FP_RESERVED_DOMAIN` for indicators instead of "host has no top-level domain".
- Pattern object paths are checked against the STIX 2.1 cyber-observables and their
  predefined extensions (neither stix2-patterns nor the OASIS validator does this):
  `PATTERN_OBJECT_TYPE_UNKNOWN` (e.g. `hostname`, `user-agent`, with the STIX alternative),
  `PATTERN_PROPERTY_UNKNOWN` (e.g. `url:valeu`, with a "did you mean"), both warnings, and
  `PATTERN_CUSTOM_PATH` (info) for `x-`/`x_`/extension-definition paths. A test keeps the
  table in line with the STIX 2.1 JSON schemas shipped with the OASIS validator.
- Regression tests for all of the above (positive and negative cases, 1 and 2 workers).

## 3.5.0 - 2026-12-16

- Language check (low priority): descriptions, note content/abstract, opinion
  explanations, external reference descriptions and similar prose that are not in the
  preferred language (English, `--language` to change) are reported as
  `LANGUAGE_NOT_PREFERRED`; `lang: en` on a text in another language as
  `LANGUAGE_TAG_MISMATCH`. New priority `low`: severity info, no effect on the quality
  score, shown in the last section of the report ("Language (low priority)") and in
  `summary.json` under `language`/`low_priority`.
- Detection is offline and deterministic: optional extra `pip install ".[lang]"`
  (py3langid, model included in the package). URLs, hashes, IPs, IDs, paths and code are
  removed first; short texts and names are skipped; only confident results are reported;
  `lang: zxx` and language-content objects are skipped. Without py3langid the check is
  skipped and the report says so; `--no-language-check` switches it off.
- CI installs the `lang` extra so the language tests run on every Python version.

## 3.4.1 - 2026-12-15

- `stix-dq compare`: `--summary-a`/`--summary-b` are checked before the comparison starts.
  A missing file, invalid JSON, a file that is not an audit `summary.json` or a
  `compare-summary.json` give a clean "invalid option" error with exit code 2 (file name
  only) instead of a traceback after the comparison. `--help` and the README say that
  these are inputs from an earlier audit run; giving only one of them is a warning.

## 3.4.0 - 2026-12-15

- A file that is damaged part-way (truncated, a missing comma, bundles glued together with
  a comma) no longer gives a quiet, partial result: the run stops with exit code 2 and no
  report, naming the file and the exact line and column (and a hint for comma-separated
  bundles). Before, the objects of the last unfinished batch were lost as well (often the
  report showed 0 objects) and the INPUT_ERROR message contained a snippet of the file
  content; the message now never contains file content.
- `--allow-partial` (audit and compare) writes the report anyway with the objects read
  before the damage; report and console are marked INCOMPLETE, exit code 2.
- Several bundles in one file separated by whitespace or newlines (concatenated JSON) are
  now read completely; before, only the first bundle was read.

## 3.3.1 - 2026-12-15

- A missing `--misp-warninglists` directory (or `--warninglist`, `--tld-list`, `--workdir`)
  is now reported before any input is read, as a clean "invalid option" error with exit
  code 2, a hint that relative paths are taken from the current directory and, for MISP,
  the `git clone` command. A directory that is not a misp-warninglists checkout (none of
  the curated lists found) is an error too, instead of a run without warninglists.
  The behaviour of an existing path is unchanged (same as 3.1.0).

## 3.3.0 - 2026-12-15

- Input check before processing: an input that is not a STIX 2.1 bundle or TAXII 2.1
  envelope (empty file, not JSON, damaged gzip, JSON array, single STIX object, no
  `objects` list, no STIX objects in it) now stops `stix-dq` and `stix-dq compare` with
  "incorrect file format", the reason per file and exit code 2, instead of a report with
  0 objects. The check is streaming (reads up to the first object) and shows file names
  only. An empty bundle/envelope is a warning; only empty inputs is an error for the audit
  (compare accepts an empty side). Non-STIX JSON files found in a directory are skipped
  with a warning.

## 3.2.0 - 2026-12-15

- New command `stix-dq compare A B`: does dataset B contain the objects of dataset A?
  Matching on the latest version in three layers (same ID identical, same ID different
  content, other ID with the same content key: SCO value / file hash / deterministic-ID
  properties, normalised indicator pattern, type + name), with ambiguous matches counted
  separately. Writes `compare.html` (printable, offline, one example per finding),
  `compare-summary.json` and a details file with one row per object (CSV or JSONL).
  `--summary-a`/`--summary-b` add the quality of both audit runs side by side and warn
  when their settings or tool versions differ; `--fail-if-missing` for pipelines.
- `stix-dq` without `compare` works exactly as before (verified with
  `tools/compare_summaries.py` and identical summary.html/issues.csv on the test datasets).
- Packaging: `license` is now the SPDX expression `BSD-3-Clause` (with `license-files`)
  and the deprecated license classifier is removed, so `pip install .` no longer shows
  setuptools deprecation warnings; requires setuptools >= 77 to build.
- Dimension labels of the report moved to `report.DIM_LABELS`/`DIM_EXPLAIN` (no output change).

## 3.1.0 - 2026-12-14

- All OASIS validator checks run again: passing any `disabled` option to stix2-validator
  (<= 3.3) silently skipped nine other checks (103 `uuid-check`, 305/306 extension checks,
  six vocabularies). Relationship-type warnings (202) are now filtered afterwards.
- Validator warnings that duplicate a check of this tool are not repeated: 277/278
  (countries, administrative area; when pycountry is installed), 103 for observables with
  ID contributing properties, 121 for spelling variants of known kill chain names.
- `VALIDATOR_CHECK_FAILED`: when a validator best-practice check crashes on an object
  (e.g. `"country": 5`, a kill chain phase without `phase_name`), the object is validated
  again with the MUST rules only, so the real schema error is reported instead of only
  `SCHEMA_VALIDATOR_EXCEPTION`.

## 3.0.0 - 2026-12-14

- Renamed to **stix-data-quality**. The single script is now the Python package
  `stix_data_quality` (src layout) with the `stix-dq` command (`pip install .`), or
  `python -m stix_data_quality` from the source tree.
- Split into modules by topic (offline guard, patterns, per-object checks, warninglists,
  overlap, consistency, worker, store, dataset checks, summary, report, CLI). Findings,
  summary and report are identical to 2.7 (verified on all test datasets and option
  combinations); only the `tool` field in summary.json changes.
- License changed from MIT to BSD 3-Clause, in line with the OASIS CTI Open Repositories.
- `pyproject.toml` replaces `requirements.txt`; `CONTRIBUTING.md` added.
- `tools/compare_summaries.py`: compare settings, totals and counts per code of two runs.

## 2.7 - 2026-12-11

- Validity periods follow the stix2 library: relationship `stop_time` must be later than
  `start_time` (equal is an error); network-traffic `end` before `start` and
  `is_active: true` with `end` (`NETWORK_TRAFFIC_ACTIVE_END`); messages show both times.
- `LOCATION_WRONG_FIELD`: region or country stored as city or name, with the fix.
- `REFERENCE_TO_INVALID_OBJECT`: references to objects that strict STIX consumers refuse;
  key finding with the number of refused objects and objects pointing to them.

## 2.6 - 2026-12-11

- Quality per source: scorecard per author with marking coverage, threat context,
  completeness, clean objects, urgent findings, errors and a score.
- `MARKING_TLP_VERSION_MIX`: TLP 1.0 markings in a dataset that also uses TLP 2.0, with
  the TLP 2.0 equivalent; TLP version split shown in the marking section.
- Print-ready A4 layout (page numbers, no split rows or charts) and a
  "Save as PDF / print" button.
- Removed `DUPLICATE_PATTERN`: fully covered by `INDICATOR_DUPLICATE` (same author) and
  `VALUE_MULTIPLE_SOURCES` (different authors).

## 2.5 - 2026-12-11

- Consistency checks: ISO 3166-1/2 for locations (with suggestions), duplicate and variant
  locations, vocabulary spelling variants, indicator vs based-on observable, CVE/ATT&CK ID
  and URL syntax, duplicate references and source-name variants, kill chain names and
  phases (ATT&CK v20.1 plus earlier tactic names), domain/e-mail/URL/AS syntax and unknown
  TLDs (`--tld-list` or MISP `tlds`).
- Completeness per object type (`INCOMPLETE_OBJECT`) and two new quality dimensions:
  Consistency and Completeness. Duplicate identity names are reported.
- Report: bars for key findings and indicator attributes; donut charts for indicator
  context, authors, missing references by type and object types.
- New optional dependency: pycountry (offline ISO 3166 data).

## 2.4 - 2026-12-11

- Overlap: same normalised value under different IDs. Same author: `INDICATOR_DUPLICATE` /
  `SCO_DUPLICATE` (urgent). Different authors: `VALUE_MULTIPLE_SOURCES` (info) with a
  top list of values reported by the most sources.
- `SCO_ID_NOT_DETERMINISTIC`: SCO ID checked against the STIX 2.1 UUIDv5.
- Multihash: `HASH_COVERED_BY_MULTIHASH` (recommendation, merge advice with context
  differences) and `HASH_PAIRING_CONFLICT` (urgent).
- New quality dimension "Uniqueness and hash consistency"; overlap section in the report.
- STIX patterns are validated and analysed in a single parse (same errors as
  `stix2patterns.run_validator`).

## 2.3 - 2026-12-10

- OPSEC: logs, reports, findings file and error messages show file names only; no full
  paths (user, host or directory names). `--show-paths` restores full paths.
- Errors are reported as a single line without traceback; `--debug` shows the traceback.

## 2.2 - 2026-12-10

- Indicator context redesigned: only relationships to threat objects count, directly or
  one hop via the observable the indicator is based on; sightings count as evidence.
  Levels: direct, via observable, sighted, thin, contextless.
- New urgent finding `INDICATOR_THIN_CONTEXT` (only labels/description).
- Indicator descriptions only count when meaningful (length, not just pattern/name/value).
- `indicator based-on <observable>` accepted by default (OpenCTI convention);
  `--strict-relationships` flags it per the STIX 2.1 relationship tables.
- `--count-container-refs` now counts report membership as weak context only.

## 2.1 - 2026-12-10

- Offline guard: internet sockets and DNS are disabled in the process and its workers
  before any dependency loads; `NetworkDisabledError` on any attempt.
- Warninglists: MISP list types honoured (cidr, hostname, string, substring, regex),
  directories accepted, the matching list is named in every finding.
- `--misp-warninglists DIR`: curated selection of MISP lists from a local checkout;
  warning when lists with frequently abused infrastructure are loaded.

## 2.0 - 2026-12-10

- Urgent fixes: false-positive detection (non-public IPs, broad CIDRs, empty-file hashes,
  reserved domains, warninglists), TLP conflicts and leaks, expired and stale indicators,
  relationship validity (STIX 2.1 relationship tables, self-references, revoked targets).
- Recommendations: confidence, duplicate patterns and entity names, provenance, label
  variants, short/boilerplate descriptions, indicator metadata, future timestamps,
  empty/observable-only reports.
- Marking chart (share of objects per TLP level) and marking combination table.
- Predefined TLP 1.0, TLP 2.0 and PAP marking definitions recognised.
- English report output; `priority` column in the findings file.

## 1.0

- Streaming, parallel STIX 2.1 audit with structure, marking, author, context and
  reference checks; HTML/JSON summary and CSV/JSONL findings.
