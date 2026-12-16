"""Object paths in STIX patterns, checked against the STIX 2.1 cyber-observable objects.

Neither stix2-patterns nor the OASIS validator checks whether `type:property`
in a pattern exists: `[url:valeu = '...']` or `[hostname:value = '...']` pass
both, but never match anything. The table below is STIX 2.1 sections 6.1-6.18
(including the predefined extensions); tests compare it with the JSON schemas
shipped with the OASIS validator.

Leaf values:
  None        a value (string, number, list of values)
  DICT        a dictionary with free keys (hashes, ipfix, ...): not checked further
  ref(...)    a *_ref(s) property; the next path step is a property of one of these types
  {...}       an object (or list of objects) with these properties
"""

import difflib

DICT = "dict"
ANY = "*"


class ref(tuple):  # noqa: N801 - reads like the spec
    def __new__(cls, *types):
        return super().__new__(cls, types)


COMMON = {"type": None, "id": None, "spec_version": None, "object_marking_refs": None,
          "granular_markings": None, "defanged": None, "extensions": None}

HASHES = {"hashes": DICT}

EXTENSIONS = {
    "file": {
        "archive-ext": {"contains_refs": ref("file", "directory"), "comment": None},
        "ntfs-ext": {"sid": None,
                     "alternate_data_streams": {"name": None, "size": None, **HASHES}},
        "pdf-ext": {"version": None, "is_optimized": None, "document_info_dict": DICT,
                    "pdfid0": None, "pdfid1": None},
        "raster-image-ext": {"image_height": None, "image_width": None,
                             "bits_per_pixel": None, "exif_tags": DICT},
        "windows-pebinary-ext": {
            "pe_type": None, "imphash": None, "machine_hex": None, "number_of_sections": None,
            "time_date_stamp": None, "pointer_to_symbol_table_hex": None,
            "number_of_symbols": None, "size_of_optional_header": None,
            "characteristics_hex": None, "file_header_hashes": DICT,
            "optional_header": {k: None for k in (
                "magic_hex", "major_linker_version", "minor_linker_version", "size_of_code",
                "size_of_initialized_data", "size_of_uninitialized_data",
                "address_of_entry_point", "base_of_code", "base_of_data", "image_base",
                "section_alignment", "file_alignment", "major_os_version", "minor_os_version",
                "major_image_version", "minor_image_version", "major_subsystem_version",
                "minor_subsystem_version", "win32_version_value_hex", "size_of_image",
                "size_of_headers", "checksum_hex", "subsystem_hex", "dll_characteristics_hex",
                "size_of_stack_reserve", "size_of_stack_commit", "size_of_heap_reserve",
                "size_of_heap_commit", "loader_flags_hex", "number_of_rva_and_sizes")} | HASHES,
            "sections": {"name": None, "size": None, "entropy": None, **HASHES},
        },
    },
    "network-traffic": {
        "http-request-ext": {"request_method": None, "request_value": None,
                             "request_version": None, "request_header": DICT,
                             "message_body_length": None,
                             "message_body_data_ref": ref("artifact")},
        "icmp-ext": {"icmp_type_hex": None, "icmp_code_hex": None},
        "socket-ext": {"address_family": None, "is_blocking": None, "is_listening": None,
                       "options": DICT, "socket_type": None, "socket_descriptor": None,
                       "socket_handle": None},
        "tcp-ext": {"src_flags_hex": None, "dst_flags_hex": None},
    },
    "process": {
        "windows-process-ext": {"aslr_enabled": None, "dep_enabled": None, "priority": None,
                                "owner_sid": None, "window_title": None, "startup_info": DICT,
                                "integrity_level": None},
        "windows-service-ext": {"service_name": None, "descriptions": None,
                                "display_name": None, "group_name": None, "start_type": None,
                                "service_dll_refs": ref("file"), "service_type": None,
                                "service_status": None},
    },
    "user-account": {
        "unix-account-ext": {"gid": None, "groups": None, "home_dir": None, "shell": None},
    },
}

ADDR = ("ipv4-addr", "ipv6-addr", "mac-addr", "domain-name")

SCO_PROPERTIES = {
    "artifact": {"mime_type": None, "payload_bin": None, "url": None, **HASHES,
                 "encryption_algorithm": None, "decryption_key": None},
    "autonomous-system": {"number": None, "name": None, "rir": None},
    "directory": {"path": None, "path_enc": None, "ctime": None, "mtime": None, "atime": None,
                  "contains_refs": ref("file", "directory")},
    "domain-name": {"value": None, "resolves_to_refs": ref("ipv4-addr", "ipv6-addr",
                                                           "domain-name")},
    "email-addr": {"value": None, "display_name": None, "belongs_to_ref": ref("user-account")},
    "email-message": {
        "is_multipart": None, "date": None, "content_type": None,
        "from_ref": ref("email-addr"), "sender_ref": ref("email-addr"),
        "to_refs": ref("email-addr"), "cc_refs": ref("email-addr"),
        "bcc_refs": ref("email-addr"), "message_id": None, "subject": None,
        "received_lines": None, "additional_header_fields": DICT, "body": None,
        "body_multipart": {"body": None, "body_raw_ref": ref("artifact", "file"),
                           "content_type": None, "content_disposition": None},
        "raw_email_ref": ref("artifact")},
    "file": {**HASHES, "size": None, "name": None, "name_enc": None, "magic_number_hex": None,
             "mime_type": None, "ctime": None, "mtime": None, "atime": None,
             "parent_directory_ref": ref("directory"), "contains_refs": ref(ANY),
             "content_ref": ref("artifact")},
    "ipv4-addr": {"value": None, "resolves_to_refs": ref("mac-addr"),
                  "belongs_to_refs": ref("autonomous-system")},
    "ipv6-addr": {"value": None, "resolves_to_refs": ref("mac-addr"),
                  "belongs_to_refs": ref("autonomous-system")},
    "mac-addr": {"value": None},
    "mutex": {"name": None},
    "network-traffic": {
        "start": None, "end": None, "is_active": None, "src_ref": ref(*ADDR),
        "dst_ref": ref(*ADDR), "src_port": None, "dst_port": None, "protocols": None,
        "src_byte_count": None, "dst_byte_count": None, "src_packets": None,
        "dst_packets": None, "ipfix": DICT, "src_payload_ref": ref("artifact"),
        "dst_payload_ref": ref("artifact"), "encapsulates_refs": ref("network-traffic"),
        "encapsulated_by_ref": ref("network-traffic")},
    "process": {"is_hidden": None, "pid": None, "created_time": None, "cwd": None,
                "command_line": None, "environment_variables": DICT,
                "opened_connection_refs": ref("network-traffic"),
                "creator_user_ref": ref("user-account"), "image_ref": ref("file"),
                "parent_ref": ref("process"), "child_refs": ref("process")},
    "software": {"name": None, "cpe": None, "swid": None, "languages": None, "vendor": None,
                 "version": None},
    "url": {"value": None},
    "user-account": {k: None for k in (
        "user_id", "credential", "account_login", "account_type", "display_name",
        "is_service_account", "is_privileged", "can_escalate_privs", "is_disabled",
        "account_created", "account_expires", "credential_last_changed",
        "account_first_login", "account_last_login")},
    "windows-registry-key": {"key": None, "values": {"name": None, "data": None,
                                                     "data_type": None},
                             "modified_time": None, "creator_user_ref": ref("user-account"),
                             "number_of_subkeys": None},
    "x509-certificate": {
        "is_self_signed": None, **HASHES, "version": None, "serial_number": None,
        "signature_algorithm": None, "issuer": None, "validity_not_before": None,
        "validity_not_after": None, "subject": None, "subject_public_key_algorithm": None,
        "subject_public_key_modulus": None, "subject_public_key_exponent": None,
        "x509_v3_extensions": {k: None for k in (
            "basic_constraints", "name_constraints", "policy_constraints", "key_usage",
            "extended_key_usage", "subject_key_identifier", "authority_key_identifier",
            "subject_alternative_name", "issuer_alternative_name",
            "subject_directory_attributes", "crl_distribution_points", "inhibit_any_policy",
            "private_key_usage_period_not_before", "private_key_usage_period_not_after",
            "certificate_policies", "policy_mappings")}},
}


# Types other tools use, with the STIX 2.1 way to express them.
TYPE_HINTS = {
    "hostname": "domain-name:value",
    "user-agent": "network-traffic:extensions.'http-request-ext'.request_header.'User-Agent'",
    "ip": "ipv4-addr:value or ipv6-addr:value",
    "email": "email-addr:value",
    "registry-key": "windows-registry-key:key",
    "x509": "x509-certificate",
}


def is_custom_type(otype):
    return otype.startswith("x-")


def is_custom_name(name):
    return name.startswith("x_") or name.startswith("x-") or \
        name.startswith("extension-definition--")


def _hint(name, choices):
    close = difflib.get_close_matches(name, sorted(choices), n=1, cutoff=0.75)
    return f" (did you mean '{close[0]}'?)" if close else ""


def type_hint(otype):
    if otype in TYPE_HINTS:
        return f" (use {TYPE_HINTS[otype]})"
    return _hint(otype, SCO_PROPERTIES)


def _props_of(types):
    """Properties of the objects a reference can point to (None = anything)."""
    if ANY in types:
        return None
    props = dict(COMMON)
    for t in types:
        props.update(SCO_PROPERTIES.get(t, {}))
    return props


def check_path(otype, path):
    """Check one object path of a pattern comparison.

    Returns None when the path exists in STIX 2.1, else (code, message).
    """
    shown = otype + ":" + ".".join(str(p) for p in path if isinstance(p, (str, int)))
    if otype not in SCO_PROPERTIES:
        if is_custom_type(otype):
            return "PATTERN_CUSTOM_PATH", f"{shown}: custom object type '{otype}'"
        return ("PATTERN_OBJECT_TYPE_UNKNOWN",
                f"{shown}: '{otype}' is not a STIX 2.1 cyber-observable type"
                f"{type_hint(otype)}; the comparison never matches standard data")
    spec = {**COMMON, **SCO_PROPERTIES[otype]}
    owner = otype
    steps = [p for p in path if isinstance(p, str)]  # list indexes and [*] are fine
    i = 0
    while i < len(steps):
        name = steps[i]
        if not isinstance(spec, dict):
            return None
        if name not in spec:
            if is_custom_name(name):
                return "PATTERN_CUSTOM_PATH", f"{shown}: custom property '{name}'"
            return ("PATTERN_PROPERTY_UNKNOWN",
                    f"{shown}: '{name}' is not a property of {owner} in STIX 2.1"
                    f"{_hint(name, spec)}; the comparison never matches standard data")
        if name == "extensions" and owner in SCO_PROPERTIES:
            if i + 1 >= len(steps):
                return None
            ext = steps[i + 1]
            known = EXTENSIONS.get(owner, {})
            if ext in known:
                spec, owner, i = known[ext], ext, i + 2
                continue
            if is_custom_name(ext):
                return "PATTERN_CUSTOM_PATH", f"{shown}: custom extension '{ext}'"
            return ("PATTERN_PROPERTY_UNKNOWN",
                    f"{shown}: '{ext}' is not a predefined extension of {owner}"
                    f"{_hint(ext, known)}; use an extension-definition for custom extensions")
        value = spec[name]
        if value is None or value == DICT:
            return None
        if isinstance(value, ref):
            spec = _props_of(value)
            if spec is None:
                return None
            owner = " or ".join(value)
        else:
            spec, owner = value, name
        i += 1
    return None
