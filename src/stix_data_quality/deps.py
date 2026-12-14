"""Third-party dependencies, imported in one place with a clear error when missing."""

import sys

__all__ = ["ijson", "ValidationOptions", "validate_instance", "run_validator", "stix_enums"]


try:
    import ijson
    from stix2validator import ValidationOptions, validate_instance
    from stix2patterns.validator import run_validator
    from stix2validator.v21 import enums as stix_enums
except ImportError as exc:
    sys.exit(
        f"Missing dependency: {exc}. Install with: "
        "python3 -m pip install ijson stix2-validator stix2-patterns"
    )
