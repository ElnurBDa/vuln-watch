"""Encrypt/decrypt GitHub tokens at rest (Fernet)."""

from cryptography.fernet import Fernet
from fastapi import HTTPException


def _fernet(key: str) -> Fernet:
    try:
        return Fernet(key.encode("utf-8") if isinstance(key, str) else key)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail="Invalid FERNET_KEY") from exc


def encrypt_github_token(*, fernet_key: str | None, plain: str | None) -> str | None:
    if not plain:
        return None
    if not fernet_key:
        raise HTTPException(
            status_code=400,
            detail="FERNET_KEY must be set in the environment to store a GitHub token",
        )
    token = _fernet(fernet_key).encrypt(plain.encode("utf-8"))
    return token.decode("ascii")


def decrypt_github_token(*, fernet_key: str | None, enc: str | None) -> str | None:
    if not enc:
        return None
    if not fernet_key:
        return None
    return _fernet(fernet_key).decrypt(enc.encode("ascii")).decode("utf-8")


def has_github_token(enc: str | None) -> bool:
    return bool(enc)


def github_token_last_four(plain: str | None) -> str | None:
    """Non-secret hint for UI (last four characters)."""
    if not plain or not str(plain).strip():
        return None
    p = str(plain).strip()
    if len(p) < 4:
        return None
    return p[-4:]
