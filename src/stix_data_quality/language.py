"""Language check: free-text fields that are not in the preferred language (English).

Checked on every object type except language-content (see object_texts): the STIX
prose properties (description, note content/abstract, opinion explanation, campaign
objective, goals, identity contact_information), external reference descriptions,
marking statements, and every string in custom properties and in extensions other
than the predefined SCO extensions. Names, aliases, vocabularies and observed values
are not checked.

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

from .pattern_paths import EXTENSIONS

# STIX 2.1 properties that hold prose written by the producer (strings, or lists of
# strings for goals). Other spec properties are names, vocabularies, ids, dates or
# observed values (an e-mail body is evidence, not the producer's text).
TEXT_FIELDS = ("description", "content", "abstract", "explanation", "objective",
               "contact_information")
TEXT_LIST_FIELDS = ("goals",)
# language-content holds translations on purpose
SKIP_TYPES = {"language-content"}
# every property name defined by STIX 2.1 (all object types and the meta objects);
# any other top-level property is custom (x_..., or a toplevel-property-extension)
# and its strings are checked. A test keeps this in line with the OASIS schemas.
SPEC_PROPERTIES = frozenset((
    "abstract", "account_created", "account_expires", "account_first_login",
    "account_last_login", "account_login", "account_type", "additional_header_fields",
    "administrative_area", "aliases", "analysis_definition_version", "analysis_ended",
    "analysis_engine_version", "analysis_sco_refs", "analysis_started",
    "architecture_execution_envs", "atime", "authors", "bcc_refs", "belongs_to_ref",
    "belongs_to_refs", "body", "body_multipart", "can_escalate_privs", "capabilities",
    "cc_refs", "child_refs", "city", "command_line", "confidence", "configuration_version",
    "contact_information", "contains_refs", "content", "content_ref", "content_type",
    "contents", "context", "count", "country", "cpe", "created", "created_by_ref",
    "created_time", "creator_user_ref", "credential", "credential_last_changed", "ctime",
    "cwd", "date", "decryption_key", "defanged", "definition", "definition_type",
    "description", "display_name", "dst_byte_count", "dst_packets", "dst_payload_ref",
    "dst_port", "dst_ref", "encapsulated_by_ref", "encapsulates_refs", "encryption_algorithm",
    "end", "environment_variables", "explanation", "extension_properties", "extension_types",
    "extensions", "external_references", "first_observed", "first_seen", "from_ref", "goals",
    "granular_markings", "hashes", "host_vm_ref", "id", "identity_class", "image_ref",
    "implementation_languages", "indicator_types", "infrastructure_types",
    "installed_software_refs", "ipfix", "is_active", "is_disabled", "is_family", "is_hidden",
    "is_multipart", "is_privileged", "is_self_signed", "is_service_account", "issuer", "key",
    "kill_chain_phases", "labels", "lang", "languages", "last_observed", "last_seen",
    "latitude", "longitude", "magic_number_hex", "malware_types", "message_id", "mime_type",
    "modified", "modified_time", "modules", "mtime", "name", "name_enc", "number",
    "number_observed", "number_of_subkeys", "object_marking_refs", "object_modified",
    "object_ref", "object_refs", "objective", "objects", "observed_data_refs",
    "opened_connection_refs", "operating_system_ref", "operating_system_refs", "opinion",
    "parent_directory_ref", "parent_ref", "path", "path_enc", "pattern", "pattern_type",
    "pattern_version", "payload_bin", "personal_motivations", "pid", "postal_code",
    "precision", "primary_motivation", "product", "protocols", "published", "raw_email_ref",
    "received_lines", "region", "relationship_type", "report_types", "resolves_to_refs",
    "resource_level", "result", "result_name", "revoked", "rir", "roles", "sample_ref",
    "sample_refs", "schema", "secondary_motivations", "sectors", "sender_ref", "serial_number",
    "sighting_of_ref", "signature_algorithm", "size", "sophistication", "source_ref",
    "spec_version", "src_byte_count", "src_packets", "src_payload_ref", "src_port", "src_ref",
    "start", "start_time", "stop_time", "street_address", "subject",
    "subject_public_key_algorithm", "subject_public_key_exponent",
    "subject_public_key_modulus", "submitted", "summary", "swid", "target_ref",
    "threat_actor_types", "to_refs", "tool_types", "tool_version", "type", "url", "user_id",
    "valid_from", "valid_until", "validity_not_after", "validity_not_before", "value",
    "values", "vendor", "version", "where_sighted_refs", "x509_v3_extensions",
))
# predefined SCO extensions hold observed values, not prose
PREDEFINED_EXTENSIONS = frozenset(name for exts in EXTENSIONS.values() for name in exts)
MAX_DEPTH = 6        # nesting levels followed in custom properties and extensions
MAX_TEXTS = 200      # texts checked per object (bounds work on odd custom data)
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


def _skip_key(key):
    return (key in ("id", "type", "spec_version", "extension_type", "hashes", "pattern")
            or key.endswith(("_ref", "_refs")))


def _walk(value, path, out, depth=0):
    """Append (path, text) for every string in a custom value (nested dicts and lists)."""
    if len(out) >= MAX_TEXTS:
        return
    if isinstance(value, str):
        out.append((path, value))
    elif depth >= MAX_DEPTH:
        return
    elif isinstance(value, dict):
        for key, sub in value.items():
            if isinstance(key, str) and not _skip_key(key):
                _walk(sub, f"{path}.{key}", out, depth + 1)
    elif isinstance(value, list):
        for i, sub in enumerate(value):
            _walk(sub, f"{path}[{i}]", out, depth + 1)


def object_texts(obj):
    """[(path, text)] of the prose of an object: STIX prose properties, goals,
    external reference descriptions, marking statements, custom properties and
    extensions (except the predefined SCO extensions, which hold observed values)."""
    out = []
    for field in TEXT_FIELDS:
        if isinstance(obj.get(field), str):
            out.append((field, obj[field]))
    for field in TEXT_LIST_FIELDS:
        if isinstance(obj.get(field), list):
            out.extend((f"{field}[{i}]", x) for i, x in enumerate(obj[field]) if isinstance(x, str))
    refs = obj.get("external_references")
    if isinstance(refs, list):
        for i, ref in enumerate(refs):
            if isinstance(ref, dict) and isinstance(ref.get("description"), str):
                out.append((f"external_references[{i}].description", ref["description"]))
    definition = obj.get("definition")
    if obj.get("type") == "marking-definition" and isinstance(definition, dict) \
            and isinstance(definition.get("statement"), str):
        out.append(("definition.statement", definition["statement"]))
    for key, value in obj.items():
        if isinstance(key, str) and key not in SPEC_PROPERTIES and not _skip_key(key):
            _walk(value, key, out)
    exts = obj.get("extensions")
    if isinstance(exts, dict):
        for name, ext in exts.items():
            if isinstance(name, str) and name not in PREDEFINED_EXTENSIONS:
                _walk(ext, f"extensions.{name}", out)
    return out[:MAX_TEXTS]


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
