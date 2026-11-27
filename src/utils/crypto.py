"""
Symmetric credential encryption utilities using Fernet.
"""

from cryptography.fernet import Fernet

from src.config import settings

# Fallback ephemeral key for development/testing when FERNET_KEY is unset
_DEV_FALLBACK_KEY: bytes = Fernet.generate_key()


def get_fernet() -> Fernet:
    """Return a Fernet instance configured with settings.fernet_key."""
    raw_key = settings.fernet_key
    if raw_key and raw_key != "your-fernet-key-generate-with-cryptography":
        return Fernet(raw_key.encode("utf-8"))
    return Fernet(_DEV_FALLBACK_KEY)


def encrypt_credential(plaintext: str) -> str:
    """Encrypt a plaintext credential string and return a UTF-8 token."""
    return get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_credential(ciphertext: str) -> str:
    """Decrypt a Fernet-encrypted credential token back to plaintext."""
    return get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def generate_fernet_key() -> str:
    """Generate a new URL-safe base64-encoded 32-byte Fernet key."""
    return Fernet.generate_key().decode("utf-8")
