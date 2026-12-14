# Contributing

Contributions are welcome: new checks, fixes, better advice texts and test cases.

## Ground rules

- **Offline, always.** The tool must never use the network. Do not add dependencies that
  download data at runtime; ship data as a file or read it from a local path.
- **No real intelligence in the repository.** Test data is synthetic
  (`tests/generate_datasets.py`). Never commit exports, reports or databases from real
  environments.
- **OPSEC.** Output shows file names only, never full paths, user or host names
  (`--show-paths` is the opt-in exception). Keep it that way in new log lines and messages.
- **Spec first.** A check that follows from the STIX 2.1 specification says so in its
  description. A check that is a quality judgement (not in the spec) is a warning or a
  recommendation, never an error.

## A new check

1. Add the code to `CODE_INFO` in `src/stix_data_quality/codes.py` (category and
   description), plus `URGENT_CODES`, `RECOMMENDATION_CODES` or `WARNING_CODES` where it
   belongs and a fix in `CODE_ADVICE`.
2. Per-object checks go in the module of their topic (`objects.py`, `overlap.py`,
   `consistency.py`) and are called from `worker.py`. Checks across objects go in
   `dataset.py`, `overlap.py` or `consistency.py` and use the SQLite store.
3. Add positive **and** negative cases to `tests/generate_datasets.py` and a test to
   `tests/test_audit.py`.
4. Document the code in the check tables of `README.md` and add a line to `CHANGELOG.md`.

## Before you open a pull request

```bash
python3 -m pip install -e ".[test]" ruff
python3 -m pytest -q
ruff check --select F,E9 src tests
```

When a change alters existing findings, compare a run before and after with
`tools/compare_summaries.py` and explain the differences in the pull request.
