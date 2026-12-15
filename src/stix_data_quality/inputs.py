"""Input discovery and streaming, and OPSEC-safe display of file names."""

import gzip
import os
import uuid
from pathlib import Path

from .deps import ijson


# --------------------------------------------------------------------------
# Input streaming
# --------------------------------------------------------------------------

def open_input(path):
    with open(path, "rb") as f:
        magic = f.read(2)
    return gzip.open(path, "rb") if magic == b"\x1f\x8b" else open(path, "rb")


# OPSEC: reports, logs and error messages show file names, not full paths, so
# they do not reveal user names, host names or directory layouts.
# --show-paths restores full paths.
_SHOW_PATHS = False


def set_show_paths(enabled):
    """Show full paths in logs, reports and findings (opt-in, see --show-paths)."""
    global _SHOW_PATHS
    _SHOW_PATHS = bool(enabled)


def show_paths():
    return _SHOW_PATHS


def shown(path):
    """How a path appears in output: file name only, unless --show-paths."""
    if path is None:
        return ""
    return str(path) if _SHOW_PATHS else (Path(path).name or str(path))


def scrub(text):
    """Remove the home and working directory from free text (exception messages)."""
    text = str(text)
    if _SHOW_PATHS:
        return text
    for base, repl in ((os.getcwd(), "."), (str(Path.home()), "~")):
        if base and base not in ("/", "."):
            text = text.replace(base, repl)
    return text


def find_inputs(paths):
    """Return [(path, label)]: label is the name shown in reports and logs."""
    files = []
    for p in map(Path, paths):
        if p.is_dir():
            for x in sorted(x for x in p.rglob("*")
                            if x.is_file() and (x.name.endswith(".json")
                                                or x.name.endswith(".json.gz"))):
                files.append((x, str(x) if _SHOW_PATHS else str(x.relative_to(p))))
        elif p.is_file():
            files.append((p, shown(p)))
        else:
            raise FileNotFoundError(f"Input not found: {shown(p)}")
    return files


class UsageError(ValueError):
    """A problem with the command line (input or option path): clean message, exit code 2."""


class InputFormatError(UsageError):
    """One or more input files cannot be processed as STIX (bundle or TAXII envelope)."""


def check_input_format(path):
    """Quick, streaming pre-check of one input file.

    Reads only up to the first object, so it costs the same for 1 KB and 10 GB.
    Returns (error, warning): error is a short reason when the file cannot be
    processed as a STIX 2.1 bundle or TAXII 2.1 envelope, warning is set for a
    valid container without objects. Messages never contain file content or paths.
    """
    try:
        with open(path, "rb") as f:
            magic = f.read(2)
        if not magic:
            return "the file is empty", None
        is_gz = magic == b"\x1f\x8b"
        with open_input(path) as f:
            try:
                first = f.read(1)
            except (OSError, EOFError):
                return "not a valid gzip file", None
            if not first:
                return "the file is empty" + (" (after gunzip)" if is_gz else ""), None
        with open_input(path) as f:
            keys, top = {}, None
            events = ijson.parse(f)
            for prefix, event, value in events:
                if top is None:
                    top = event
                    if event == "start_array":
                        return ("a JSON array, not a STIX bundle or TAXII envelope (expected an "
                                "object with an 'objects' array)"), None
                    if event != "start_map":
                        return "a single JSON value, not a STIX bundle or TAXII envelope", None
                    continue
                if prefix == "" and event == "map_key":
                    keys[value] = True
                elif prefix in ("type", "id") and event in ("string", "null", "number"):
                    keys[prefix] = value
                elif prefix == "objects":
                    if event != "start_array":
                        return "'objects' is not a list", None
                    prefix2, event2, _ = next(events, ("", None, None))
                    if event2 == "end_array":
                        return None, "the file contains no objects (empty 'objects' list)"
                    if event2 != "start_map":
                        return "'objects' does not contain JSON objects", None
                    has_type = False
                    for prefix2, event2, value2 in events:
                        if prefix2 == "objects.item" and event2 == "map_key" and value2 == "type":
                            has_type = True
                            break
                        if prefix2 == "objects.item" and event2 == "end_map":
                            break
                    if not has_type:
                        return "the first entry of 'objects' has no 'type': not STIX objects", None
                    return None, None
                elif prefix == "" and event == "end_map":
                    break
            if keys.get("type") == "bundle" or "more" in keys or "next" in keys:
                return None, "the file contains no objects (no 'objects' list)"
            if isinstance(keys.get("type"), str) and "objects" not in keys:
                return ("a single STIX object, not a bundle (wrap it in a bundle: "
                        "{\"type\": \"bundle\", \"id\": ..., \"objects\": [...]})"), None
            return ("JSON, but not a STIX bundle or TAXII envelope (no 'objects' list)"), None
    except ijson.JSONError:
        return "not valid JSON", None
    except (OSError, EOFError, UnicodeDecodeError):
        return "not valid JSON (or a damaged gzip file)", None


def check_inputs(inputs, given, warn=None, allow_empty=False):
    """Pre-check all inputs and return the usable ones.

    inputs: [(path, label)] from find_inputs; given: the paths as given on the
    command line. A file named explicitly that cannot be processed is an error
    (InputFormatError, listing every such file). A file found while searching a
    directory is skipped with a warning, so a stray JSON file (a manifest, an
    earlier summary.json) does not stop the run. An empty bundle/envelope is a
    warning. No usable file, or only empty ones, is an error unless allow_empty
    (compare accepts an empty side).
    """
    explicit = {Path(p).resolve() for p in given if Path(p).is_file()}
    errors, usable, empty = [], [], 0
    for path, label in inputs:
        error, warning = check_input_format(path)
        if error and Path(path).resolve() in explicit:
            errors.append(f"{label}: {error}")
        elif error:
            if warn:
                warn(f"Warning: skipped {label}: {error}")
        else:
            usable.append((path, label))
            if warning:
                empty += 1
                if warn:
                    warn(f"Warning: {label}: {warning}")
    if errors:
        raise InputFormatError(
            "incorrect file format, expected a STIX 2.1 bundle or TAXII 2.1 envelope "
            "(.json or .json.gz):\n  " + "\n  ".join(errors))
    if not usable:
        raise InputFormatError("no STIX bundle or TAXII envelope found in the input")
    if empty == len(usable) and not allow_empty:
        raise InputFormatError("no STIX objects found: every input file is empty")
    return usable


def inspect_header(path, file_no):
    """Read only the start of the file (before the objects array)."""
    issues = []
    header, found = {}, False
    with open_input(path) as f:
        for prefix, event, value in ijson.parse(f):
            if prefix == "objects" and event == "start_array":
                found = True
                break
            if prefix in ("type", "id") and event in ("string", "null"):
                header[prefix] = value
    if not found:
        raise ValueError("no top-level 'objects' array (STIX bundle/TAXII envelope)")
    if header.get("type") not in (None, "bundle"):
        issues.append(("error", "ROOT_TYPE", None, None, file_no, 0, "type",
                       f"Root type is {header['type']!r}, expected bundle"))
    if header.get("type") == "bundle":
        bundle_id = header.get("id")
        try:
            if not isinstance(bundle_id, str) or not bundle_id.startswith("bundle--"):
                raise ValueError("not bundle--UUID")
            if uuid.UUID(bundle_id.split("--", 1)[1]).version != 4:
                raise ValueError("bundle ID requires UUIDv4")
        except ValueError as exc:
            issues.append(("error", "BUNDLE_ID", bundle_id, "bundle", file_no, 0, "id", str(exc)))
    return issues


def iter_batches(files, labels, batch_size, file_issues):
    for file_no, path in enumerate(files):
        try:
            file_issues.extend(inspect_header(path, file_no))
            batch = []
            with open_input(path) as f:
                for pos, obj in enumerate(ijson.items(f, "objects.item", use_float=True),
                                          start=1):
                    batch.append((pos, obj))
                    if len(batch) >= batch_size:
                        yield file_no, batch
                        batch = []
            if batch:
                yield file_no, batch
        except Exception as exc:  # noqa: BLE001 - keep going with the other files
            file_issues.append(("error", "INPUT_ERROR", None, None, file_no, 0, "input",
                                f"Cannot (fully) process {labels[file_no]}: "
                                f"{type(exc).__name__}: {scrub(exc)}"))
