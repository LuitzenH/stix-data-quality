"""Command line interface."""

import argparse
import collections
import concurrent.futures as cf
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from .consistency import pycountry
from .dataset import dataset_checks
from .deps import ijson
from .inputs import (InputFormatError, UsageError, check_inputs, find_inputs, iter_batches, scrub,
                     set_show_paths, show_paths, shown)
from .report import export_issues, write_html
from .store import Store
from .summary import build_summary
from .warninglists import Warninglist
from .worker import _init_worker, process_batch


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

RELATIVE_HINT = "a relative path is taken from the directory you run stix-dq in"


def check_option_paths(args):
    """Fail fast, before any input is read, when a list given on the command line is missing."""
    problems = []
    if args.misp_warninglists:
        repo = Path(args.misp_warninglists)
        if not repo.is_dir():
            problems.append(
                f"--misp-warninglists: directory not found: {shown(repo)} ({RELATIVE_HINT}; "
                "get it once with: git clone https://github.com/MISP/misp-warninglists)")
        else:
            found, _ = Warninglist.recommended_files(repo)
            if not found:
                problems.append(
                    f"--misp-warninglists: {shown(repo)} is not a misp-warninglists checkout "
                    "(no lists/<name>/list.json of the curated selection found)")
    for path in args.warninglist:
        if not Path(path).exists():
            problems.append(f"--warninglist: not found: {shown(path)} ({RELATIVE_HINT})")
    if args.tld_list and not Path(args.tld_list).is_file():
        problems.append(f"--tld-list: file not found: {shown(args.tld_list)} ({RELATIVE_HINT})")
    if args.workdir and not Path(args.workdir).is_dir():
        problems.append(f"--workdir: directory not found: {shown(args.workdir)} ({RELATIVE_HINT})")
    if problems:
        raise UsageError("\n  ".join(["invalid option:"] + problems)
                         if len(problems) > 1 else "invalid option: " + problems[0])


def run(args):
    t0 = time.time()
    check_option_paths(args)

    def log(msg):
        if not args.quiet:
            print(f"[{time.time() - t0:7.1f}s] {msg}", file=sys.stderr, flush=True)

    inputs = find_inputs(args.input)
    if not inputs:
        raise InputFormatError("no .json/.json.gz files found in the input")
    inputs = check_inputs(inputs, args.input,
                          warn=lambda msg: print(msg, file=sys.stderr, flush=True))
    files = [f for f, _ in inputs]
    labels = [label for _, label in inputs]
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    issues_path = out_dir / args.issues_file

    if ijson.backend != "yajl2_c":
        log(f"Note: ijson is using backend '{ijson.backend}' (slow). "
            "Reinstall ijson to get the C backend (yajl2_c).")
    wl = None
    args.warninglist_sources = []
    if args.warninglist or args.misp_warninglists:
        wl = Warninglist()
        wl_files = Warninglist.expand(args.warninglist)
        if args.misp_warninglists:
            rec, missing = Warninglist.recommended_files(args.misp_warninglists)
            wl_files += rec
            if missing:
                log("Recommended MISP lists not found in this checkout: " + ", ".join(missing))
        seen = set()
        for path in wl_files:
            if path.resolve() not in seen:
                seen.add(path.resolve())
                wl.load(path)
        args.warninglist_sources = wl.sources
        log(f"{len(wl.sources)} warninglist(s) loaded:")
        for src in wl.sources:
            log(f"  {src}")
        if wl.risky:
            log("WARNING: these lists contain infrastructure that attackers use a lot "
                "(cloud, VPN, Tor, dynamic DNS, very large top lists); a match is not proof "
                "that an indicator is benign: " + ", ".join(sorted(wl.risky)))
    tlds, tld_source = None, None
    tld_file = Path(args.tld_list) if args.tld_list else None
    if tld_file is None and args.misp_warninglists:
        for cand in (Path(args.misp_warninglists) / "lists" / "tlds" / "list.json",
                     Path(args.misp_warninglists) / "tlds" / "list.json"):
            if cand.is_file():
                tld_file = cand
                break
    if tld_file:
        if not tld_file.is_file():
            raise FileNotFoundError(f"TLD list not found: {shown(tld_file)}")
        text = tld_file.read_text(encoding="utf-8", errors="replace")
        try:
            data = json.loads(text)
            entries = data["list"] if isinstance(data, dict) else data
        except (json.JSONDecodeError, KeyError):
            entries = [ln.split("#", 1)[0] for ln in text.splitlines()]
        tlds = frozenset(str(e).strip().lower().lstrip(".") for e in entries if str(e).strip())
        label = ("MISP warninglist 'tlds'" if not args.tld_list else shown(tld_file))
        tld_source = f"{label} ({len(tlds):,} TLDs)"
        log(f"TLD list: {tld_source}")
    else:
        log("No TLD list (use --tld-list or --misp-warninglists): unknown-TLD check skipped")
    args.tld_source = tld_source
    if pycountry is None:
        log("pycountry not installed: ISO 3166 location checks skipped "
            "(python3 -m pip install pycountry)")
    from . import language as langmod
    if args.no_language_check:
        args.language_state = "off"
    elif langmod.available():
        args.language_state = "on"
    else:
        args.language_state = "unavailable"
        log("py3langid not installed: language check skipped "
            "(python3 -m pip install '.[lang]' or py3langid; works offline)")
    future = datetime.fromtimestamp(time.time() + 86400, timezone.utc)
    cfg = {"warninglist": wl, "min_description": args.min_description, "tlds": tlds,
           "strict_relationships": args.strict_relationships,
           "language": args.language if args.language_state == "on" else None,
           "future_limit": future.strftime("%Y-%m-%dT%H:%M:%S.%fZ")}
    log(f"{len(files)} file(s), {args.workers} worker(s), "
        f"schema validation {'off' if args.skip_schema else 'on'}")

    workdir_ctx = (tempfile.TemporaryDirectory(prefix="stix-quality-", dir=args.workdir)
                   if not args.keep_db else None)
    db_dir = Path(workdir_ctx.name) if workdir_ctx else out_dir
    db_path = db_dir / "audit.sqlite"
    if db_path.exists():
        db_path.unlink()
    st = Store(db_path)
    file_issues = []

    try:
        batches = iter_batches(files, labels, args.batch_size, file_issues)
        done, last_log = 0, 0
        if args.workers <= 1:
            _init_worker(args.skip_schema, cfg)
            for file_no, batch in batches:
                st.store(process_batch(file_no, batch))
                done += len(batch)
                if args.progress_every and done - last_log >= args.progress_every:
                    last_log = done
                    log(f"{done:,} objects processed")
        else:
            with cf.ProcessPoolExecutor(args.workers, initializer=_init_worker,
                                        initargs=(args.skip_schema, cfg)) as ex:
                pending = collections.deque()
                max_inflight = args.workers * 4  # bounded: constant memory use
                for file_no, batch in batches:
                    pending.append(ex.submit(process_batch, file_no, batch))
                    while len(pending) >= max_inflight:
                        res = pending.popleft().result()
                        st.store(res)
                        done += res[3]["objects"]
                        if args.progress_every and done - last_log >= args.progress_every:
                            last_log = done
                            log(f"{done:,} objects processed")
                while pending:
                    st.store(pending.popleft().result())
        st.add_issues(file_issues)
        damaged = [x[7] for x in file_issues if x[1] == "INPUT_ERROR"]
        if damaged and not args.allow_partial:
            raise InputFormatError(
                "damaged input, the results would be incomplete, so no report was written:\n  "
                + "\n  ".join(damaged)
                + "\nFix the file(s), or use --allow-partial to write the report anyway.")
        log(f"Streaming done: {st.stats['objects']:,} objects. Dataset checks...")

        dataset_checks(st, args, log)
        summary = build_summary(st, args, labels, time.time() - t0)
        if damaged:
            summary["incomplete_inputs"] = damaged
        log("Writing reports...")
        written = export_issues(st, issues_path, labels, args.max_issues_per_code,
                                args.csv_delimiter)
        summary["issues_file"] = issues_path.name
        summary["issues_written"] = written
        (out_dir / "summary.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        write_html(summary, out_dir / "summary.html", issues_path.name)
        st.db.close()
    finally:
        if workdir_ctx:
            workdir_ctx.cleanup()

    # console summary
    t, d = summary["totals"], summary["quality_scores_pct"]
    print(f"\nSTIX data quality: {len(files)} file(s), "
          f"{t['unique_objects']:,} unique objects ({t['objects_incl_versions']:,} incl. versions)")
    print(f"Errors: {t['errors']:,} | Warnings: {t['warnings']:,} | Info: {t['info']:,} | "
          f"Overall score: {summary['overall_quality_pct']}%")
    print(f"Urgent fixes: {t['urgent_findings']:,} | Recommendations: "
          f"{t['recommendation_findings']:,}")
    for x in summary["urgent_fixes"]:
        if x["count"]:
            print(f"  URGENT  {x['code']:<28} {x['count']:>10,}")
    for k, v in d.items():
        print(f"  {k:<18} {'n/a' if v is None else f'{v:5.1f}%'}")
    ind = summary["indicators"]
    print(f"Indicators: {ind['active']:,} active, {ind['threat_context']:,} with threat context, "
          f"{ind['thin_context']:,} thin, {ind['contextless']:,} contextless, "
          f"{ind['expired']:,} expired")
    print(f"Missing references: {summary['references']['missing']:,}")
    lg = summary["language"]
    if lg["state"] == "on":
        print(f"Language (low priority): {lg['texts']:,} texts in {lg['objects']:,} objects not in "
              f"'{lg['preferred']}'" + (", " + ", ".join(f"{x['language']} {x['texts']:,}"
                                                          for x in lg["by_language"][:5])
                                        if lg["by_language"] else ""))
    where = out_dir if show_paths() else Path(out_dir.name)
    print(f"\nSummary:  {where / 'summary.html'}")
    print(f"Figures:  {where / 'summary.json'}")
    print(f"Findings: {where / issues_path.name} ({written:,} rows)")
    if args.keep_db:
        print(f"SQLite:   {where / db_path.name}")

    if summary.get("incomplete_inputs"):
        print("\nWARNING: the results are INCOMPLETE, these inputs are damaged:", file=sys.stderr)
        for msg in summary["incomplete_inputs"]:
            print(f"  {msg}", file=sys.stderr)
        return 2
    if args.fail_on_warning and t["warnings"]:
        return 1
    return 1 if t["errors"] else 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "compare":
        from .compare import main as compare_main
        return compare_main(argv[1:])
    p = argparse.ArgumentParser(
        prog="stix-dq", description="Data quality audit for a complete STIX 2.1 dataset",
        epilog="Compare two datasets: stix-dq compare A B (see stix-dq compare --help)")
    p.add_argument("--input", "-i", nargs="+", required=True,
                   help="Bundles/envelopes (.json or .json.gz) or directories")
    p.add_argument("--out-dir", "-o", default="stix-quality-report",
                   help="Directory for summary.html, summary.json and the issues file")
    p.add_argument("--issues-file", default="issues.csv",
                   help="Findings file name; .csv (semicolon-separated, Excel) or .jsonl")
    p.add_argument("--csv-delimiter", default=";",
                   help="CSV delimiter (default ';' for Excel with EU locale; use ',' otherwise)")
    p.add_argument("--workers", "-w", type=int, default=os.cpu_count() or 1,
                   help="Number of parallel processes (default: number of CPUs)")
    p.add_argument("--batch-size", type=int, default=500,
                   help="Objects per batch sent to a worker")
    p.add_argument("--skip-schema", action="store_true",
                   help="Skip OASIS schema validation (much faster; other checks still run)")
    p.add_argument("--marking-scope", choices=["all", "sdo-sro"], default="all",
                   help="Which objects must carry a marking (default includes SCOs)")
    p.add_argument("--count-container-refs", action="store_true",
                   help="Count report/grouping/note membership as weak context for indicators "
                        "(thin instead of contextless); never as threat context")
    p.add_argument("--strict-relationships", action="store_true",
                   help="Also flag 'indicator based-on <observable>': the STIX 2.1 spec only "
                        "defines based-on -> observed-data, but OpenCTI and others use SCOs")
    p.add_argument("--complete-dataset", action="store_true",
                   help="Report missing references as errors instead of warnings")
    p.add_argument("--max-issues-per-code", type=int, default=0,
                   help="Max rows per code in the issues file (0 = all); totals stay complete")
    p.add_argument("--warninglist", action="append", default=[],
                   help="Warninglist file or directory: MISP list.json (type honoured) or text "
                        "(one IP/CIDR/domain/hash per line). Directories are searched for "
                        "list.json and *.txt. Repeatable. Nothing is downloaded")
    p.add_argument("--misp-warninglists", metavar="DIR", default=None,
                   help="Local checkout of github.com/MISP/misp-warninglists: load the curated "
                        "selection of lists that (almost) never contain real indicators")
    p.add_argument("--tld-list", metavar="FILE", default=None,
                   help="List of valid top-level domains (text or MISP list.json) for the "
                        "unknown-TLD check; taken from --misp-warninglists when not given")
    p.add_argument("--stale-days", type=int, default=365,
                   help="Indicator without valid_until counts as stale after N days without update")
    p.add_argument("--min-description", type=int, default=20,
                   help="Descriptions shorter than N characters are reported as too short")
    p.add_argument("--boilerplate-min", type=int, default=25,
                   help="Report a description as boilerplate when it occurs on N+ objects")
    p.add_argument("--language", default="en", metavar="CODE",
                   help="Preferred language of descriptions, notes and other prose "
                        "(ISO 639-1, default en); other languages are reported with low "
                        "priority at the end of the report")
    p.add_argument("--no-language-check", action="store_true",
                   help="Skip the language check (it needs the optional py3langid package, "
                        "which runs offline)")
    p.add_argument("--workdir", default=None,
                   help="Directory for the temporary SQLite database (pick a disk with space)")
    p.add_argument("--keep-db", action="store_true",
                   help="Keep audit.sqlite in --out-dir for your own SQL queries")
    p.add_argument("--allow-partial", action="store_true",
                   help="Write the report even when an input is damaged part-way (the objects "
                        "before the damage are used; the report is marked incomplete, exit code 2)")
    p.add_argument("--fail-on-warning", action="store_true",
                   help="Exit code 1 on warnings")
    p.add_argument("--progress-every", type=int, default=50000,
                   help="Log progress every N objects (0 = off)")
    p.add_argument("--quiet", "-q", action="store_true", help="No progress messages")
    p.add_argument("--show-paths", action="store_true",
                   help="Show full file paths in logs, reports and errors (default: file names "
                        "only, so output does not reveal user, host or directory names)")
    p.add_argument("--debug", action="store_true",
                   help="Show a full Python traceback on errors (contains full paths)")
    args = p.parse_args(argv)
    if args.workers < 1 or args.batch_size < 1 or args.max_issues_per_code < 0:
        p.error("--workers and --batch-size must be >= 1, --max-issues-per-code >= 0")
    if len(args.csv_delimiter) != 1:
        p.error("--csv-delimiter must be a single character")
    args.language = args.language.strip().lower()
    if not (len(args.language) in (2, 3) and args.language.isalpha()):
        p.error("--language must be an ISO 639 language code such as en")
    set_show_paths(args.show_paths)
    try:
        return run(args)
    except KeyboardInterrupt:
        sys.exit("Interrupted")
    except UsageError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - clean message instead of a traceback
        if args.debug:
            raise
        if isinstance(exc, OSError) and exc.filename:
            msg = f"{exc.strerror or type(exc).__name__}: {shown(exc.filename)}"
        else:
            msg = scrub(exc)
        sys.exit(f"Error: {msg} (run with --debug for details)")
