"""
SHA-256 checksum utilities for configuration integrity verification.
"""

import hashlib


def compute_config_checksum(config_data: str) -> str:
    """Compute SHA-256 hex digest of a configuration string."""
    return hashlib.sha256(config_data.encode("utf-8")).hexdigest()


def verify_checksum(config_data: str, expected_checksum: str) -> bool:
    """Verify that config_data matches expected_checksum."""
    return compute_config_checksum(config_data) == expected_checksum
