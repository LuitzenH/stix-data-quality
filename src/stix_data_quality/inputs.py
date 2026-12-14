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
