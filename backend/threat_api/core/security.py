"""Password hashing, password policy, access tokens and refresh tokens.

* Passwords are hashed with Argon2id (pwdlib defaults: 64 MiB, 3 passes, 4 lanes).
  A plaintext password is never stored or logged.
* Access tokens are short-lived JWTs signed with HS256. Only HS256 is accepted on
  decode, and issuer, audience, expiry and every required claim are checked.
* Refresh tokens are 256-bit random strings. Only their SHA-256 hash is stored.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any

import jwt
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from .common_passwords import COMMON_PASSWORDS
from .errors import AppError

# --- Usernames ---------------------------------------------------------------

USERNAME_PATTERN = re.compile(r"^[a-z0-9_.-]{3,32}$")


def normalize_username(username: str) -> str:
    return username.strip().lower()


def check_username(username: str) -> str:
    """Return the normalised username, or raise ValueError with a safe message."""
    normalized = normalize_username(username)
    if not USERNAME_PATTERN.fullmatch(normalized):
        raise ValueError(
            "username must be 3-32 characters: lower-case letters, digits, '_', '.' or '-'"
        )
    return normalized


# --- Password policy ---------------------------------------------------------

MIN_PASSWORD_LENGTH = 12
# Upper bound so a huge password cannot be used to make hashing expensive.
MAX_PASSWORD_LENGTH = 128
_TRAILING_PADDING = re.compile(r"[\d\W_]+$")


def password_problems(password: str, *, username: str | None = None) -> list[str]:
    """Reasons a new password is not acceptable. An empty list means it is fine."""
    problems: list[str] = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append(f"must be at most {MAX_PASSWORD_LENGTH} characters")
    if password != password.strip():
        problems.append("must not start or end with spaces")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
        problems.append("must not contain control characters")
    lowered = password.lower()
    stem = _TRAILING_PADDING.sub("", lowered)
    if lowered in COMMON_PASSWORDS or stem in COMMON_PASSWORDS:
        problems.append("is too common")
    if len(set(password)) < 5:
        problems.append("must use at least 5 different characters")
    if username and normalize_username(username) in lowered:
        problems.append("must not contain the username")
    return problems


# --- Password hashing --------------------------------------------------------

_password_hash = PasswordHash((Argon2Hasher(),))

# Each Argon2 hash or verification allocates its memory cost (m=65536 KiB = 64 MiB).
# At most this many run at once in the process; others wait, then get 503 server_busy.
MAX_CONCURRENT_HASHES = 2
HASH_WAIT_SECONDS = 5.0
_hash_slots = threading.BoundedSemaphore(MAX_CONCURRENT_HASHES)


class ServerBusy(AppError):
    def __init__(self) -> None:
        super().__init__(503, "server_busy", "The server is busy. Try again shortly.",
                         headers={"Retry-After": "5"})


@contextmanager
def _hash_slot() -> Iterator[None]:
    if not _hash_slots.acquire(timeout=HASH_WAIT_SECONDS):
        raise ServerBusy()
    try:
        yield
    finally:
        _hash_slots.release()


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    """Verifying against this for unknown users keeps the response time the same
    whether or not the username exists. Created on first use, not at import."""
    with _hash_slot():
        return _password_hash.hash(secrets.token_urlsafe(24))


def hash_password(password: str) -> str:
    with _hash_slot():
        return _password_hash.hash(password)


def verify_password(password: str, password_hash: str) -> tuple[bool, str | None]:
    """(matches, new_hash). new_hash is set when the stored hash uses old parameters."""
    if len(password) > MAX_PASSWORD_LENGTH:
        burn_password_check(password)
        return False, None
    with _hash_slot():
        try:
            return _password_hash.verify_and_update(password, password_hash)
        except Exception:  # unreadable or foreign hash format: treat as a failed match
            return False, None


def burn_password_check(password: str) -> None:
    """Spend the same time as a real verification (for unknown or locked accounts)."""
    dummy = _dummy_hash()
    with _hash_slot():
        _password_hash.verify(password[:MAX_PASSWORD_LENGTH], dummy)


# --- Access tokens (JWT) -----------------------------------------------------

JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_TYPE = "access"
_REQUIRED_CLAIMS = ["sub", "iat", "exp", "jti", "iss", "aud", "typ", "pwc"]


class TokenError(Exception):
    """The access token is missing, malformed, expired or not trusted."""


@dataclass(frozen=True)
class AccessClaims:
    user_id: int
    password_changed: int
    token_id: str


def password_marker(password_changed_at: datetime | None) -> int:
    """Microsecond timestamp of the last password change (0 = never changed).

    It is put in each access token; a token whose marker no longer matches the
    user's record was issued before a password change and is rejected.
    """
    if password_changed_at is None:
        return 0
    return int(password_changed_at.timestamp() * 1_000_000)


def create_access_token(
    *,
    user_id: int,
    role: str,
    password_changed_at: datetime | None,
    secret: str,
    issuer: str,
    audience: str,
    lifetime: timedelta,
    now: datetime,
) -> str:
    claims: dict[str, Any] = {
        "sub": str(user_id),
        # Informational only: authorisation always uses the role stored in the database.
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + lifetime).timestamp()),
        "jti": uuid.uuid4().hex,
        "iss": issuer,
        "aud": audience,
        "typ": ACCESS_TOKEN_TYPE,
        "pwc": password_marker(password_changed_at),
    }
    return jwt.encode(claims, secret, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str, *, secret: str, issuer: str, audience: str) -> AccessClaims:
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[JWT_ALGORITHM],
            issuer=issuer,
            audience=audience,
            options={"require": _REQUIRED_CLAIMS},
            leeway=5,
        )
    except jwt.PyJWTError as exc:
        raise TokenError(type(exc).__name__) from None
    if claims.get("typ") != ACCESS_TOKEN_TYPE:
        raise TokenError("wrong token type")
    subject, marker = claims.get("sub"), claims.get("pwc")
    if not isinstance(subject, str) or not subject.isdigit() or not isinstance(marker, int):
        raise TokenError("malformed claims")
    return AccessClaims(user_id=int(subject), password_changed=marker, token_id=str(claims["jti"]))


# --- Refresh tokens ----------------------------------------------------------

REFRESH_TOKEN_BYTES = 32  # 256 bits
_REFRESH_TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")


def new_refresh_token() -> str:
    return secrets.token_urlsafe(REFRESH_TOKEN_BYTES)


def looks_like_refresh_token(value: str) -> bool:
    return bool(_REFRESH_TOKEN_PATTERN.fullmatch(value))


def hash_refresh_token(token: str) -> str:
    """SHA-256 hex digest. Fine for 256-bit random tokens; no salt or slow hash needed."""
    return hashlib.sha256(token.encode("ascii")).hexdigest()
