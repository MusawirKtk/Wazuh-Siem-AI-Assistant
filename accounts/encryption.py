"""
Field-level encryption for sensitive credential fields.

Uses Fernet symmetric encryption (AES-128-CBC + HMAC-SHA256).
The key is derived from FIELD_ENCRYPTION_KEY in settings (a 32-byte
URL-safe base64 string). Generate one with:

    python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
"""
from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
import base64


def _get_fernet() -> Fernet:
    key = getattr(settings, 'FIELD_ENCRYPTION_KEY', None)
    if not key:
        raise ValueError(
            "FIELD_ENCRYPTION_KEY is not set in settings. "
            "Generate one with: python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\""
        )
    return Fernet(key.encode() if isinstance(key, str) else key)


def encrypt(plaintext: str) -> str:
    """Encrypt a string and return a URL-safe base64 token."""
    if not plaintext:
        return plaintext
    return _get_fernet().encrypt(plaintext.encode()).decode()


def decrypt(token: str) -> str:
    """Decrypt a Fernet token back to plaintext."""
    if not token:
        return token
    try:
        return _get_fernet().decrypt(token.encode()).decode()
    except (InvalidToken, Exception):
        return ''


class EncryptedCharField:
    """
    Descriptor that transparently encrypts/decrypts a backing model field.

    Usage in a model:
        _wazuh_password = models.TextField(blank=True)
        wazuh_manager_password = EncryptedCharField('_wazuh_password')
    """
    def __init__(self, backing_field: str):
        self.backing_field = backing_field

    def __set_name__(self, owner, name):
        self.name = name

    def __get__(self, obj, objtype=None):
        if obj is None:
            return self
        raw = getattr(obj, self.backing_field, '')
        return decrypt(raw) if raw else ''

    def __set__(self, obj, value):
        setattr(obj, self.backing_field, encrypt(value) if value else '')
