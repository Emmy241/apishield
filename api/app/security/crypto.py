"""Encryption at rest for test-identity secrets (threat model T4).

Fernet (AES-128-CBC + HMAC-SHA256, authenticated) with a key derived from
APISHIELD_SECRET_KEY by HKDF-SHA256 under a purpose-specific ``info`` label, so the session
CSRF key and the encryption key are independent even though one secret is configured.

Rotating APISHIELD_SECRET_KEY makes stored identity secrets undecryptable; they must then be
re-entered (documented in docs/limitations.md).
"""

from __future__ import annotations

import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_INFO = b"apishield/test-identity-secrets/v1"


class SecretBox:
    def __init__(self, secret_key: str) -> None:
        derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO).derive(
            secret_key.encode()
        )
        self._fernet = Fernet(base64.urlsafe_b64encode(derived))

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except InvalidToken:
            raise ValueError("stored secret cannot be decrypted with the current key") from None
