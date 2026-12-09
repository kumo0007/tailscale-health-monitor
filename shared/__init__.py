"""THM shared primitives (schema, token hashing, redaction)."""

from shared.auth_crypto import (
    DeviceSecrets,
    hash_device_token,
    mint_device_secrets,
    token_shape_ok,
    verify_device_token,
)
from shared.redact import redact_mapping, redact_text, SECRET_FIELD_NAMES
from shared.schema import (
    MAX_REPORT_BYTES,
    SchemaError,
    validate_report,
    validate_report_bytes,
)

__all__ = [
    "DeviceSecrets",
    "MAX_REPORT_BYTES",
    "SECRET_FIELD_NAMES",
    "SchemaError",
    "hash_device_token",
    "mint_device_secrets",
    "redact_mapping",
    "redact_text",
    "token_shape_ok",
    "validate_report",
    "validate_report_bytes",
    "verify_device_token",
]
