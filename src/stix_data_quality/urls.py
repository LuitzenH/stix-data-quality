"""Checks on how a URL is written (url:value in SCOs and patterns, external references).

RFC 3986 does not allow < > " \\ ` { } ^ | or whitespace unencoded. The checks
look for the ways these turn up in practice: copy/paste and parser leftovers at
the start or end of a value, doubled or misspelled schemes, unencoded
characters in the path or query and defanged values that can never match.
An apostrophe is a valid URL character (RFC 3986 sub-delims) and is never
reported inside a URL.
"""

import re

# A value that starts with one of these (or starts or ends with whitespace) was
# cut from HTML, JSON, a log line or a table: the stray character is part of the
# value. A stray character at the end is reported as not percent-encoded.
EDGE_CHARS = set("|\"'\\<>`{}^")
# Not allowed unencoded in the path, query or fragment (RFC 3986 section 2).
UNENCODED_CHARS = set("<>\"\\`{}^")
SCHEMES = r"(?:https?|ftp|hxxps?|fxp)"
DOUBLED_SCHEME_RE = re.compile(rf"^{SCHEMES}:/*{SCHEMES}(?::/*|\.//|//)", re.I)
SCHEME_TYPO_RE = re.compile(r"^(https?|ftp)(\.//|;//|:/(?!/)|//|:\\\\)", re.I)
DEFANGED_SCHEME_RE = re.compile(r"^(?:hxxps?|fxp)(?::|\[:\])", re.I)
DEFANGED_MARK_RE = re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[:\]|\[://\]|\[/\]", re.I)


def _show(ch):
    return "space" if ch == " " else "whitespace" if ch.isspace() else ch


def _after_authority(value):
    """The part after scheme://host[:port] (path, query and fragment)."""
    m = re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://[^/?#]*", value)
    return value[m.end():] if m else None


def looks_defanged(value):
    v = value.strip()
    return bool(DEFANGED_SCHEME_RE.match(v) or DEFANGED_MARK_RE.search(v))


def url_findings(value, defanged_ok=False):
    """Return [(code, message)] for one URL value; empty when it looks fine.

    defanged_ok: the SCO says defanged: true, so a defanged value is expected.
    After a finding in BLOCKING the caller skips its generic validity message.
    """
    if not isinstance(value, str) or not value:
        return []
    out = []
    shown = value[:120]
    first, last = value[0], value[-1]
    edge = []
    if first.isspace() or first in EDGE_CHARS:
        edge.append(f"starts with '{_show(first)}'")
    if last.isspace():
        edge.append(f"ends with '{_show(last)}'")
    if edge:
        out.append(("URL_EDGE_CHARACTER", f"'{shown}' {' and '.join(edge)}; "
                    "the value cannot match as written"))
    v = value.strip().strip("".join(EDGE_CHARS))
    m = DOUBLED_SCHEME_RE.match(v)
    if m:
        out.append(("URL_SCHEME_MALFORMED", f"'{shown}' has a doubled scheme "
                    f"('{m.group(0)}')"))
    else:
        m = SCHEME_TYPO_RE.match(v)
        if m:
            out.append(("URL_SCHEME_MALFORMED", f"'{shown}' has '{m.group(0)}' instead of "
                        f"'{m.group(1).lower()}://'"))
    if not defanged_ok and looks_defanged(v):
        out.append(("URL_DEFANGED", f"'{shown}' is defanged; a defanged value never "
                    "matches real traffic"))
    rest = _after_authority(v)
    if rest:
        bad = sorted({c for c in rest if c in UNENCODED_CHARS or c.isspace()},
                     key=lambda c: (c != " ", c))
        if bad:
            out.append(("URL_NOT_PERCENT_ENCODED",
                        f"'{shown}' has {', '.join(repr(_show(c)) for c in bad)} in the "
                        "path or query; these must be percent-encoded (RFC 3986)"))
        if "|" in rest:
            out.append(("URL_PIPE_CHARACTER", f"'{shown}' has '|' in the path or query; "
                        "usually written as %7C"))
    return out


# Findings after which the generic "URL is not valid" message adds nothing.
BLOCKING = {"URL_SCHEME_MALFORMED", "URL_DEFANGED", "URL_EDGE_CHARACTER"}
