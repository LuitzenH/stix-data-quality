"""Language check: free-text fields that are not in the preferred language (English).

Uses py3langid (optional extra: ``pip install .[lang]``), a deterministic n-gram
classifier whose model ships inside the package. It is loaded from the local
package directory: nothing is downloaded and, like everything in this tool, it
runs with the network disabled (see offline.py).

Only longer prose is checked: URLs, e-mail addresses, IPs, hashes, STIX and
CVE/ATT&CK identifiers, file paths and code are removed first, and a text needs
at least MIN_LETTERS letters and MIN_WORDS words (MIN_LETTERS_NON_LATIN letters
in a non-Latin script). A text counts as another
language only when the classifier is confident that it is *not* English
(P(preferred) < MAX_PREFERRED_PROB) and the best other language has at least
MIN_OTHER_PROB; mixed texts and short names are left alone.

Findings are severity info, priority "low", category "language": they never
change the quality score and are shown at the end of the report.
"""

import hashlib
import re

# fields with prose, per object (top level) and in external_references
TEXT_FIELDS = ("description", "content", "abstract", "explanation", "opinion",
               "x_opencti_description", "x_mitre_detection", "x_mitre_detail")
SKIP_TYPES = {"language-content", "marking-definition", "extension-definition"}
MIN_LETTERS = 40
MIN_WORDS = 6
MIN_LETTERS_NON_LATIN = 15
MAX_PREFERRED_PROB = 0.10
MIN_OTHER_PROB = 0.50
CACHE_SIZE = 50000

LANGUAGE_NAMES = {
    "af": "Afrikaans", "ar": "Arabic", "bg": "Bulgarian", "bn": "Bengali", "ca": "Catalan",
    "cs": "Czech", "cy": "Welsh", "da": "Danish", "de": "German", "el": "Greek",
    "en": "English", "eo": "Esperanto", "es": "Spanish", "et": "Estonian", "eu": "Basque",
    "fa": "Persian", "fi": "Finnish", "fr": "French", "ga": "Irish", "gl": "Galician",
    "he": "Hebrew", "hi": "Hindi", "hr": "Croatian", "hu": "Hungarian", "id": "Indonesian",
    "is": "Icelandic", "it": "Italian", "ja": "Japanese", "ka": "Georgian", "kk": "Kazakh",
    "ko": "Korean", "lt": "Lithuanian", "lv": "Latvian", "mk": "Macedonian", "ms": "Malay",
    "mt": "Maltese", "nb": "Norwegian", "nl": "Dutch", "nn": "Norwegian (Nynorsk)",
    "no": "Norwegian", "pl": "Polish", "pt": "Portuguese", "ro": "Romanian", "ru": "Russian",
    "sk": "Slovak", "sl": "Slovenian", "sq": "Albanian", "sr": "Serbian", "sv": "Swedish",
    "sw": "Swahili", "th": "Thai", "tl": "Tagalog", "tr": "Turkish", "uk": "Ukrainian",
    "ur": "Urdu", "vi": "Vietnamese", "zh": "Chinese",
}

_NOISE = re.compile(
    r"```.*?```|`[^`]*`"                                   # code
    r"|\[([^\]]*)\]\([^)]*\)"                               # markdown link -> keep text
    r"|\b(?:https?|hxxps?|ftp)://\S+|\bwww\.\S+"            # URLs (also defanged)
    r"|\S+@\S+\.\S+"                                        # e-mail
    r"|\b[a-z][a-z0-9-]*--[0-9a-fA-F-]{36}\b"               # STIX ids
    r"|\b[0-9a-fA-F]{16,}\b"                                # hashes, long hex
    r"|\b\d{1,3}(?:\[?\.\]?\d{1,3}){3}(?:/\d+)?\b"          # IPv4 (also defanged)
    r"|\b[0-9a-fA-F:]{2,}:[0-9a-fA-F:]+\b"                  # IPv6-ish
    r"|\bCVE-\d{4}-\d+\b|\b[TSGM]A?\d{4}(?:\.\d{3})?\b"     # CVE, ATT&CK ids
    r"|(?:[A-Za-z]:)?(?:[\\/][\w.$-]+){2,}",                # file paths
    re.S | re.I)

_IDENT = None
_CACHE = {}


def available():
    """True when py3langid can be imported (no download, no network)."""
    try:
        import py3langid  # noqa: F401
    except ImportError:
        return False
    return True


def _identifier():
    global _IDENT
    if _IDENT is None:
        from py3langid.langid import MODEL_FILE, LanguageIdentifier
        _IDENT = LanguageIdentifier.from_model_file(MODEL_FILE, norm_probs=True)
    return _IDENT


_COLUMNS = {}


def _column(ident, lang):
    """First model column of a language (aliases share the first column's score)."""
    if lang not in _COLUMNS:
        cols = [k for k, name in enumerate(ident.nb_classes) if name == lang]
        _COLUMNS[lang] = cols[0] if cols else None
    return _COLUMNS[lang]


def clean_text(text):
    """Text without URLs, hashes, IPs, ids, paths and code; whitespace collapsed."""
    text = _NOISE.sub(lambda m: f" {m.group(1)} " if m.group(1) else " ", text)
    return " ".join(text.split())


def long_enough(text):
    """Enough prose to judge: 40 letters and 6 words, or 15 letters in a non-Latin
    script (Chinese, Japanese and Thai do not separate words with spaces)."""
    letters = sum(map(str.isalpha, text))
    if letters >= MIN_LETTERS_NON_LATIN and _latin_share(text) < 0.5:
        return True
    if letters < MIN_LETTERS:
        return False
    words = sum(1 for w in text.split() if any(map(str.isalpha, w)))
    return words >= MIN_WORDS


def _is_latin(ch):
    # Basic Latin to Latin Extended-B, IPA, and Latin Extended Additional
    return ch < "\u02b0" or "\u1e00" <= ch <= "\u1eff"


def _latin_share(text):
    if text.isascii():
        return 1.0
    letters = [ch for ch in text if ch.isalpha()]
    if not letters:
        return 1.0
    return sum(1 for ch in letters if _is_latin(ch)) / len(letters)


def detect(text, preferred="en"):
    """(language, probability) when `text` is confidently not `preferred`, else None.

    Returns None for short or noisy texts and for texts in the preferred language.
    Results are cached by text hash (the same description is often repeated).
    """
    cleaned = clean_text(text)
    if not long_enough(cleaned):
        return None
    key = hashlib.sha1(f"{preferred}|{cleaned}".encode("utf-8")).digest()
    if key in _CACHE:
        return _CACHE[key]
    ident = _identifier()
    scores = ident._decide(cleaned)  # one probability per model column (fast path of rank())
    i = int(scores.argmax())
    best, best_p = ident.nb_classes[i], float(scores[i])
    j = _column(ident, preferred)
    pref_p = float(scores[j]) if j is not None else 0.0
    result = None
    if best != preferred and pref_p < MAX_PREFERRED_PROB:
        if best_p >= MIN_OTHER_PROB:
            result = (best, best_p)
        elif preferred == "en" and _latin_share(cleaned) < 0.5:
            # non-Latin script: certainly not English, even if the exact language is unsure
            result = (best, best_p)
    if len(_CACHE) >= CACHE_SIZE:
        _CACHE.clear()
    _CACHE[key] = result
    return result


def language_name(code):
    return LANGUAGE_NAMES.get(code, code)


def object_texts(obj):
    """[(path, text)] of the prose fields of an object."""
    out = []
    for field in TEXT_FIELDS:
        if isinstance(obj.get(field), str):
            out.append((field, obj[field]))
    refs = obj.get("external_references")
    if isinstance(refs, list):
        for i, ref in enumerate(refs):
            if isinstance(ref, dict) and isinstance(ref.get("description"), str):
                out.append((f"external_references[{i}].description", ref["description"]))
    return out


def language_checks(obj, defer, stats, preferred="en"):
    """Defer LANGUAGE_NOT_PREFERRED / LANGUAGE_TAG_MISMATCH findings for one object."""
    if obj.get("type") in SKIP_TYPES:
        return
    tag = obj.get("lang")
    tag = tag.strip().lower() if isinstance(tag, str) else None
    if tag == "zxx":  # "no linguistic content" (STIX 2.1 / RFC 5646)
        return
    base_tag = tag.split("-")[0] if tag else None
    for path, text in object_texts(obj):
        stats["language_texts_seen"] += 1
        found = detect(text, preferred)
        if found is None:
            continue
        lang, prob = found
        stats["language_texts_other"] += 1
        if prob < MIN_OTHER_PROB:  # non-Latin script, exact language unsure
            name = f"an unidentified non-Latin-script language (best guess {language_name(lang)})"
            lang = "und"
        else:
            name = language_name(lang)
        if not tag:
            tag_note = "lang is not set"
        elif base_tag == lang:
            tag_note = f"lang is '{tag}'"
        else:
            tag_note = f"lang is '{tag}', which does not match"
        defer("LANGUAGE_NOT_PREFERRED", path,
              f"{path} looks like {name} [{lang}] ({prob:.0%}), not "
              f"{language_name(preferred)}; {tag_note}")
        if base_tag == preferred:
            defer("LANGUAGE_TAG_MISMATCH", "lang",
                  f"lang is '{tag}' but {path} looks like {name} [{lang}]")
