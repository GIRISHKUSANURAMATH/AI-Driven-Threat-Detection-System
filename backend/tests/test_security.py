"""Unit tests for password hashing, password policy, JWTs and refresh tokens."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from threat_api.core import security

SECRET = "unit-test-secret-5b1e9c7a3f2d8e6b4a0c9f7e5d3b1a8c"
ISS, AUD = "threat-api", "threat-dashboard"
NOW = datetime(2026, 11, 17, 12, 0, tzinfo=UTC)


# --- usernames ---------------------------------------------------------------


@pytest.mark.parametrize("name", ["alice", "Bob_01", "  carol.d-x  ", "abc"])
def test_valid_usernames_are_normalised(name: str) -> None:
    assert security.check_username(name) == name.strip().lower()


@pytest.mark.parametrize("name", ["ab", "a" * 33, "al ice", "alice!", "ålice", "", "a/b"])
def test_invalid_usernames_are_rejected(name: str) -> None:
    with pytest.raises(ValueError):
        security.check_username(name)


# --- password policy ---------------------------------------------------------


def test_a_strong_password_passes() -> None:
    assert security.password_problems("Correct-Horse-Battery-42", username="alice") == []


@pytest.mark.parametrize(
    ("password", "fragment"),
    [
        ("Short-1a", "at least 12"),
        ("x" * 129 + "Ab1", "at most 128"),
        (" Leading-space-pw1", "spaces"),
        ("Has\ttab-character1", "control"),
        ("password123456", "too common"),
        ("Password!!2024", "too common"),
        ("qwertyuiop12", "too common"),
        ("aaaaaaaaaaaa", "5 different"),
        ("abababababab1", "5 different"),
        ("my-alice-password-x9", "username"),
    ],
)
def test_weak_passwords_are_rejected(password: str, fragment: str) -> None:
    problems = security.password_problems(password, username="alice")
    assert any(fragment in problem for problem in problems), problems


def test_policy_messages_never_contain_the_password() -> None:
    password = "password123456"
    assert all(password not in p for p in security.password_problems(password))


# --- hashing -----------------------------------------------------------------


def test_hashes_are_argon2id_with_the_documented_parameters() -> None:
    hashed = security.hash_password("Correct-Horse-Battery-42")
    assert hashed.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert "Correct-Horse-Battery-42" not in hashed
    # Salted: the same password hashes differently each time.
    assert hashed != security.hash_password("Correct-Horse-Battery-42")


def test_verify_accepts_the_right_password_only() -> None:
    hashed = security.hash_password("Correct-Horse-Battery-42")
    assert security.verify_password("Correct-Horse-Battery-42", hashed) == (True, None)
    assert security.verify_password("correct-horse-battery-42", hashed) == (False, None)
    assert security.verify_password("", hashed) == (False, None)


def test_hashes_with_old_parameters_are_upgraded() -> None:
    weak = PasswordHash((Argon2Hasher(time_cost=1, memory_cost=8192, parallelism=1),))
    old_hash = weak.hash("Correct-Horse-Battery-42")
    matches, new_hash = security.verify_password("Correct-Horse-Battery-42", old_hash)
    assert matches and new_hash is not None
    assert new_hash.startswith("$argon2id$v=19$m=65536,t=3,p=4$")


@pytest.mark.parametrize("stored", ["", "plaintext", "$2b$12$notarealbcrypthash", "$argon2id$x"])
def test_unreadable_hashes_never_match(stored: str) -> None:
    assert security.verify_password("plaintext", stored) == (False, None)


def test_overlong_passwords_never_match() -> None:
    long_password = "A1-" + "x" * 200
    hashed = security.hash_password("Correct-Horse-Battery-42")
    assert security.verify_password(long_password, hashed) == (False, None)


# --- access tokens -----------------------------------------------------------


def _token(**overrides: object) -> str:
    values: dict[str, object] = {
        "user_id": 7,
        "role": "analyst",
        "password_changed_at": NOW - timedelta(days=1),
        "secret": SECRET,
        "issuer": ISS,
        "audience": AUD,
        "lifetime": timedelta(minutes=15),
        "now": datetime.now(UTC),
    }
    values.update(overrides)
    return security.create_access_token(**values)  # type: ignore[arg-type]


def _decode(token: str, **overrides: str) -> security.AccessClaims:
    values = {"secret": SECRET, "issuer": ISS, "audience": AUD, **overrides}
    return security.decode_access_token(token, **values)


def _claims(token: str) -> dict[str, object]:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _forge(claims: dict[str, object], *, key: str = SECRET, algorithm: str = "HS256") -> str:
    return jwt.encode(claims, key, algorithm=algorithm)


def test_round_trip_and_claims() -> None:
    changed = NOW - timedelta(days=1)
    token = _token(password_changed_at=changed)
    claims = _claims(token)
    assert set(claims) == {"sub", "role", "iat", "exp", "jti", "iss", "aud", "typ", "pwc"}
    assert claims["exp"] - claims["iat"] == 15 * 60  # type: ignore[operator]
    decoded = _decode(token)
    assert decoded.user_id == 7
    assert decoded.password_changed == security.password_marker(changed)


def test_two_tokens_have_different_ids() -> None:
    assert _claims(_token())["jti"] != _claims(_token())["jti"]


@pytest.mark.parametrize(
    "overrides",
    [{"secret": "another-secret-that-is-long-enough-1234567"}, {"issuer": "x"}, {"audience": "x"}],
)
def test_wrong_secret_issuer_or_audience_is_rejected(overrides: dict[str, str]) -> None:
    with pytest.raises(security.TokenError):
        _decode(_token(), **overrides)


def test_expired_tokens_are_rejected() -> None:
    token = _token(now=datetime.now(UTC) - timedelta(minutes=16))
    with pytest.raises(security.TokenError):
        _decode(token)


def test_tampered_payload_is_rejected() -> None:
    header, payload, signature = _token().split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["sub"] = "1"
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    with pytest.raises(security.TokenError):
        _decode(f"{header}.{forged}.{signature}")


def test_unsigned_and_other_algorithm_tokens_are_rejected() -> None:
    claims = _claims(_token())
    unsigned = jwt.encode(claims, None, algorithm="none")
    with pytest.raises(security.TokenError):
        _decode(unsigned)
    with pytest.raises(security.TokenError):
        _decode(_forge(claims, algorithm="HS512", key=SECRET * 2))


@pytest.mark.parametrize("missing", ["sub", "exp", "iat", "jti", "iss", "aud", "typ", "pwc"])
def test_every_claim_is_required(missing: str) -> None:
    claims = _claims(_token())
    del claims[missing]
    with pytest.raises(security.TokenError):
        _decode(_forge(claims))


@pytest.mark.parametrize(("claim", "value"), [("typ", "refresh"), ("sub", "abc"), ("pwc", "0")])
def test_wrong_claim_values_are_rejected(claim: str, value: str) -> None:
    claims = _claims(_token())
    claims[claim] = value
    with pytest.raises(security.TokenError):
        _decode(_forge(claims))


@pytest.mark.parametrize("garbage", ["", "abc", "a.b.c", "Bearer x"])
def test_garbage_is_rejected(garbage: str) -> None:
    with pytest.raises(security.TokenError):
        _decode(garbage)


def test_password_marker() -> None:
    assert security.password_marker(None) == 0
    assert security.password_marker(NOW) == int(NOW.timestamp()) * 1_000_000


# --- refresh tokens ----------------------------------------------------------


def test_refresh_tokens_are_random_256_bit_and_stored_hashed() -> None:
    first, second = security.new_refresh_token(), security.new_refresh_token()
    assert first != second
    assert len(base64.urlsafe_b64decode(first + "=")) == 32
    assert security.looks_like_refresh_token(first)
    digest = security.hash_refresh_token(first)
    assert len(digest) == 64 and digest != first and first not in digest


@pytest.mark.parametrize("bad", ["", "short", "x" * 44, "a" * 42 + "!", "a" * 43 + "\n"])
def test_malformed_refresh_tokens_are_recognised(bad: str) -> None:
    assert not security.looks_like_refresh_token(bad)
