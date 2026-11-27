"""Login, lockout, sessions (refresh-token families) and password changes.

Every function here writes through admitted transactions (stage B6,
storage.admission), including on failure paths, so that failed-login counters and
audit entries are saved even when the request is refused. If the write class needed
to record an outcome is stopped, the request is refused with 503 before the password
is checked. Error messages are deliberately the same for an unknown username, a wrong
password, a locked account and a deactivated account, so the response does not
reveal which usernames exist or whether a guessed password was right.

Stage B6-0:

* A successful login checks the password (Argon2) without holding the database write
  lock, then re-checks the account inside one ``BEGIN IMMEDIATE`` transaction: the
  stored password hash must still be the one that was checked, and the account must
  still be active and not locked. If the hash changed meanwhile the login is refused
  with ``credentials_changed``, which does not count towards lockout. An upgraded hash
  is written only if the stored hash is still the one that was checked.
* A user has at most ``MAX_ACTIVE_SESSIONS`` active sessions (unrevoked, unexpired
  refresh-token families). A login that would exceed it first ends the sessions used
  least recently (oldest last refresh). Eviction, the new session and their audit
  entries are one transaction, and the count is taken under the write lock, so
  concurrent logins cannot exceed the limit.
* "End every session" (password change) touches only unexpired, unrevoked tokens, so
  its size does not grow with the user's history.
* Refresh calls ``limit_user`` (per-user rate limit) before anything is written.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..config import Settings
from ..core import security
from ..core.errors import AppError
from ..db.models import ROLES, RefreshToken, User
from ..db.session import get_engine, session_scope
from ..db.types import utc_now
from ..storage import admission, inventory
from . import audit

# Most active sessions (refresh-token families) one user may have at once.
MAX_ACTIVE_SESSIONS = 20


def now() -> datetime:
    """Current UTC time. Tests replace this to move the clock."""
    return utc_now()


def _after_password_check() -> None:
    """Called between the password check and the locked re-check. Tests replace this
    to change the account at exactly that moment."""


class InvalidCredentials(AppError):
    def __init__(self) -> None:
        super().__init__(
            401,
            "invalid_credentials",
            "Incorrect username or password, or the account cannot sign in right now.",
            headers={"WWW-Authenticate": "Bearer"},
        )


class CredentialsChanged(AppError):
    def __init__(self) -> None:
        super().__init__(
            401,
            "credentials_changed",
            "The account's password changed while signing in. Sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )


class InvalidRefreshToken(AppError):
    def __init__(self) -> None:
        super().__init__(401, "invalid_refresh_token", "The session has ended. Sign in again.")


class InvalidCurrentPassword(AppError):
    def __init__(self) -> None:
        super().__init__(400, "invalid_current_password", "The current password is incorrect.")


class WeakPassword(AppError):
    def __init__(self, problems: list[str]) -> None:
        message = "The new password does not meet the policy: " + "; ".join(problems)
        super().__init__(422, "weak_password", message)
        self.problems = problems


@dataclass(frozen=True)
class IssuedSession:
    user: User
    access_token: str
    expires_in: int
    refresh_token: str
    refresh_expires_at: datetime


# --- Helpers -----------------------------------------------------------------


def _find_user(session: Session, username: str) -> User | None:
    normalized = security.normalize_username(username)
    if not security.USERNAME_PATTERN.fullmatch(normalized):
        return None
    return session.scalars(select(User).where(User.username == normalized)).one_or_none()


def _is_locked(user: User, at: datetime) -> bool:
    return user.locked_until is not None and user.locked_until > at


def _issue(
    session: Session,
    settings: Settings,
    user: User,
    *,
    at: datetime,
    family_id: str | None = None,
    expires_at: datetime | None = None,
) -> tuple[IssuedSession, RefreshToken]:
    """Create an access token and a stored refresh token (not yet committed)."""
    raw_refresh = security.new_refresh_token()
    row = RefreshToken(
        user_id=user.id,
        token_hash=security.hash_refresh_token(raw_refresh),
        family_id=family_id or str(uuid.uuid4()),
        issued_at=at,
        expires_at=expires_at or at + timedelta(hours=settings.refresh_token_hours),
    )
    session.add(row)
    session.flush()
    lifetime = timedelta(minutes=settings.access_token_minutes)
    access = security.create_access_token(
        user_id=user.id,
        role=user.role,
        password_changed_at=user.password_changed_at,
        secret=settings.require_jwt_secret(),
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        lifetime=lifetime,
        now=at,
    )
    issued = IssuedSession(
        user=user,
        access_token=access,
        expires_in=int(lifetime.total_seconds()),
        refresh_token=raw_refresh,
        refresh_expires_at=row.expires_at,
    )
    return issued, row


def _revoke_family(session: Session, family_id: str, at: datetime) -> int:
    result = session.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=at)
    )
    return int(result.rowcount)  # type: ignore[attr-defined]


def _revoke_all_for_user(session: Session, user_id: int, at: datetime) -> int:
    """End every active session of a user. Expired tokens are left as they are, so the
    work does not grow with the user's history."""
    result = session.execute(
        update(RefreshToken)
        .where(
            RefreshToken.user_id == user_id,
            RefreshToken.revoked_at.is_(None),
            RefreshToken.expires_at > at,
        )
        .values(revoked_at=at)
    )
    return int(result.rowcount)  # type: ignore[attr-defined]


def _active_tokens(session: Session, user_id: int, at: datetime) -> list[RefreshToken]:
    """The current token of each active session, least recently used first.

    A session's current token was issued at its last login or refresh, so the
    oldest ``issued_at`` is the session used least recently.
    """
    return list(
        session.scalars(
            select(RefreshToken)
            .where(
                RefreshToken.user_id == user_id,
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > at,
            )
            .order_by(RefreshToken.issued_at, RefreshToken.id)
        )
    )


def _evict_for_new_session(
    session: Session, user: User, at: datetime, client_ip: str | None
) -> int:
    """End the least recently used sessions so a new one fits under the limit.
    Runs inside the login's locked transaction; the caller commits."""
    active = _active_tokens(session, user.id, at)
    excess = len(active) - (MAX_ACTIVE_SESSIONS - 1)
    evicted = 0
    for token in active[: max(excess, 0)]:
        _revoke_family(session, token.family_id, at)
        audit.record(
            session,
            action="auth.session_evicted",
            outcome="success",
            user_id=user.id,
            username=user.username,
            target_type="user",
            target_id=str(user.id),
            client_ip=client_ip,
            details={
                "family_id": token.family_id,
                "last_used_at": token.issued_at.isoformat(),
                "reason": "session_limit",
                "limit": MAX_ACTIVE_SESSIONS,
            },
        )
        evicted += 1
    return evicted


def _register_failure(
    session: Session, settings: Settings, user: User, at: datetime, client_ip: str | None
) -> None:
    """Count a wrong password; lock the account when the threshold is reached."""
    user.failed_login_count += 1
    if user.failed_login_count >= settings.lockout_threshold:
        user.locked_until = at + timedelta(minutes=settings.lockout_minutes)
        user.failed_login_count = 0
        audit.record(
            session,
            action="auth.lockout",
            outcome="success",
            user_id=user.id,
            username=user.username,
            target_type="user",
            target_id=str(user.id),
            client_ip=client_ip,
            details={"minutes": settings.lockout_minutes},
        )


# --- Login -------------------------------------------------------------------


def _write(settings: Settings, class_name: str, ops: Any = None
           ) -> AbstractContextManager[Session]:
    """An admitted main-database transaction (stage B6: storage.admission)."""
    return admission.write(settings, class_name, ops)


def _record_login_failure(settings: Settings, user_id: int | None, *, reason: str,
                          outcome: str, count: bool, client_ip: str | None) -> None:
    """Failed or refused login: lockout counters (if ``count``) and the audit entry."""
    with _write(settings, "login_failure") as tx:
        at = now()
        user = tx.get(User, user_id) if user_id is not None else None
        if count and user is not None:
            _register_failure(tx, settings, user, at, client_ip)
        audit.record(
            tx,
            action="auth.login",
            outcome=outcome,
            user_id=user.id if user else None,
            username=user.username if user else None,
            target_type="user" if user else None,
            target_id=str(user.id) if user else None,
            client_ip=client_ip,
            details={"reason": reason},
        )


def login(
    session: Session,
    settings: Settings,
    *,
    username: str,
    password: str,
    client_ip: str | None,
) -> IssuedSession:
    # Stage B6: if either outcome could not be recorded, refuse before the password is
    # checked, so a stopped write class can neither skip the lockout count nor reveal
    # whether the password was right.
    admission.ensure_available(settings.database_url, "login_failure", "login_success")
    at = now()
    user = _find_user(session, username)

    def refuse(reason: str, outcome: str = "failed", *, count: bool = False) -> InvalidCredentials:
        _record_login_failure(settings, user.id if user else None, reason=reason,
                              outcome=outcome, count=count, client_ip=client_ip)
        return InvalidCredentials()

    if user is None:
        security.burn_password_check(password)
        session.rollback()
        raise refuse("unknown_user")
    if not user.is_active:
        security.burn_password_check(password)
        session.rollback()
        raise refuse("inactive", "denied")
    if _is_locked(user, at):
        # The password is not checked while locked, so guessing cannot continue.
        security.burn_password_check(password)
        session.rollback()
        raise refuse("locked", "denied")

    checked_hash = user.password_hash
    matches, new_hash = security.verify_password(password, checked_hash)
    user_id = user.id
    session.rollback()  # nothing was written; ends any open read before the locked part
    if not matches:
        raise refuse("wrong_password", count=True)

    _after_password_check()
    return _complete_login(settings, user_id, checked_hash, new_hash, client_ip)


def _complete_login(
    settings: Settings,
    user_id: int,
    checked_hash: str,
    new_hash: str | None,
    client_ip: str | None,
) -> IssuedSession:
    """The locked part of a successful password check: re-check the account, end the
    least recently used sessions if the limit is reached, start the new session and
    record it. One admitted transaction (class login_success); all of it or none."""
    refusal: AppError | None = None
    issued: IssuedSession | None = None
    with _write(settings, "login_success", inventory.login_success_ops(user_id)) as tx:
        at = now()
        user = tx.scalars(
            select(User).where(User.id == user_id).with_for_update()
        ).one_or_none()
        reason, outcome = None, "failed"
        if user is None or user.password_hash != checked_hash:
            reason, refusal = "credentials_changed", CredentialsChanged()
        elif not user.is_active:
            reason, outcome, refusal = "inactive", "denied", InvalidCredentials()
        elif _is_locked(user, at):
            reason, outcome, refusal = "locked", "denied", InvalidCredentials()
        if refusal is not None:
            # Recorded, but not counted as a failed attempt: the password was right.
            audit.record(
                tx,
                action="auth.login",
                outcome=outcome,
                user_id=user.id if user else None,
                username=user.username if user else None,
                target_type="user" if user else None,
                target_id=str(user.id) if user else None,
                client_ip=client_ip,
                details={"reason": reason},
            )
        else:
            assert user is not None
            if new_hash is not None:
                # Only if the stored hash is still the one that was checked.
                tx.execute(
                    update(User)
                    .where(User.id == user.id, User.password_hash == checked_hash)
                    .values(password_hash=new_hash)
                )
            user.failed_login_count = 0
            user.locked_until = None
            user.last_login_at = at
            evicted = _evict_for_new_session(tx, user, at, client_ip)
            issued, _row = _issue(tx, settings, user, at=at)
            audit.record(
                tx,
                action="auth.login",
                outcome="success",
                user_id=user.id,
                username=user.username,
                target_type="user",
                target_id=str(user.id),
                client_ip=client_ip,
                details={"evicted_count": evicted} if evicted else None,
            )
    if refusal is not None:
        raise refusal
    assert issued is not None
    return issued


# --- Refresh -----------------------------------------------------------------


class _RotationLost(Exception):
    """Another request rotated the same token first: roll back, refuse."""


def refresh(
    session: Session,
    settings: Settings,
    *,
    raw_token: str | None,
    client_ip: str | None,
    limit_user: Callable[[int], None] | None = None,
) -> IssuedSession:
    """Rotate a refresh token. Reusing an already-rotated token ends the whole session.

    ``limit_user(user_id)`` is called once the token's user is known and before
    anything is written; it raises to refuse the request (per-user rate limit).
    Every outcome that writes (rotation, or a refusal that revokes or is recorded)
    is one admitted transaction of class ``refresh``; the token is read again inside
    it, under the write lock.
    """
    if not raw_token or not security.looks_like_refresh_token(raw_token):
        raise InvalidRefreshToken()
    token_hash = security.hash_refresh_token(raw_token)
    row = session.scalars(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    ).one_or_none()
    if row is None:
        raise InvalidRefreshToken()
    user_id = row.user_id
    session.rollback()
    if limit_user is not None:
        limit_user(user_id)

    refused = False
    issued: IssuedSession | None = None
    try:
        with _write(settings, "refresh") as tx:
            at = now()
            row = tx.scalars(
                select(RefreshToken).where(RefreshToken.token_hash == token_hash)
            ).one()
            user = tx.get(User, row.user_id)
            assert user is not None  # foreign key with ON DELETE CASCADE

            def refuse(reason: str, *, revoke_family: bool) -> None:
                revoked = _revoke_family(tx, row.family_id, at) if revoke_family else 0
                audit.record(
                    tx,
                    action="auth.refresh",
                    outcome="denied",
                    user_id=user.id,
                    username=user.username,
                    target_type="user",
                    target_id=str(user.id),
                    client_ip=client_ip,
                    details={"reason": reason, "revoked_count": revoked},
                )

            if row.revoked_at is not None:
                # A token that was already exchanged is being used again: it may have
                # been copied. End every token of that login session.
                if row.replaced_by_id is not None:
                    refuse("reused_rotated_token", revoke_family=True)
                else:
                    refuse("revoked", revoke_family=False)
                refused = True
            elif row.expires_at <= at:
                refuse("expired", revoke_family=True)
                refused = True
            elif not user.is_active:
                refuse("inactive", revoke_family=True)
                refused = True
            else:
                # The new token keeps the session's original end time: refreshing does
                # not extend a login beyond refresh_token_hours.
                issued, new_row = _issue(
                    tx, settings, user, at=at, family_id=row.family_id,
                    expires_at=row.expires_at,
                )
                claimed = tx.execute(
                    update(RefreshToken)
                    .where(RefreshToken.id == row.id, RefreshToken.revoked_at.is_(None))
                    .values(revoked_at=at, replaced_by_id=new_row.id)
                )
                if claimed.rowcount != 1:  # type: ignore[attr-defined]
                    raise _RotationLost()
                audit.record(
                    tx,
                    action="auth.refresh",
                    outcome="success",
                    user_id=user.id,
                    username=user.username,
                    target_type="user",
                    target_id=str(user.id),
                    client_ip=client_ip,
                )
    except _RotationLost:
        raise InvalidRefreshToken() from None
    if refused or issued is None:
        raise InvalidRefreshToken()
    return issued


# --- Logout ------------------------------------------------------------------


def logout(
    session: Session,
    settings: Settings,
    *,
    raw_token: str | None,
    access_user: User | None,
    client_ip: str | None,
) -> int | None:
    """End the login session named by the refresh cookie.

    The refresh cookie alone is enough: whoever holds it could already refresh that
    session, so letting it end the session grants nothing new. This is what makes
    logout work after the 15-minute access token has expired. ``access_user`` is the
    user of a valid access token, if one was sent; it is used only for the audit
    entry when there is no usable cookie.

    Returns the number of tokens revoked, or None if neither a known refresh cookie
    nor a valid access token identified anyone (nothing is recorded then).
    """
    token_hash = None
    if raw_token and security.looks_like_refresh_token(raw_token):
        token_hash = security.hash_refresh_token(raw_token)
        known = session.scalars(
            select(RefreshToken.id).where(RefreshToken.token_hash == token_hash)
        ).one_or_none()
        if known is None:
            token_hash = None
    access_user_id = access_user.id if access_user is not None else None
    session.rollback()
    if token_hash is None and access_user_id is None:
        return None
    with _write(settings, "logout") as tx:
        at = now()
        row = None
        if token_hash is not None:
            row = tx.scalars(
                select(RefreshToken).where(RefreshToken.token_hash == token_hash)
            ).one_or_none()
        if row is not None:
            user = tx.get(User, row.user_id)
            method = "refresh_cookie"
            revoked = _revoke_family(tx, row.family_id, at)
        else:
            user, method, revoked = tx.get(User, access_user_id), "access_token", 0
        assert user is not None  # foreign key with ON DELETE CASCADE
        audit.record(
            tx,
            action="auth.logout",
            outcome="success",
            user_id=user.id,
            username=user.username,
            target_type="user",
            target_id=str(user.id),
            client_ip=client_ip,
            details={"revoked_count": revoked, "method": method},
        )
    return revoked


# --- Password change ---------------------------------------------------------


def change_password(
    session: Session,
    settings: Settings,
    *,
    user: User,
    current_password: str,
    new_password: str,
    client_ip: str | None,
) -> IssuedSession:
    """Change the password, end every existing session and start a new one.

    Access tokens issued before the change stop working immediately, because they
    carry the previous password-change time. Stage B6: each outcome is one admitted
    transaction (audit_only for refusals that record only an entry, login_failure for
    a wrong current password, password_change for the change); the change re-checks
    under the write lock that the stored hash is still the one that was verified.
    """
    admission.ensure_available(settings.database_url, "audit_only", "login_failure",
                               "password_change")
    at = now()
    user_id = user.id
    checked_hash = user.password_hash
    locked = _is_locked(user, at)
    username = user.username
    session.rollback()

    def audit_failure(tx: Session, target: User | None, reason: str) -> None:
        audit.record(
            tx,
            action="auth.password_change",
            outcome="failed",
            user_id=user_id,
            username=target.username if target else username,
            target_type="user",
            target_id=str(user_id),
            client_ip=client_ip,
            details={"reason": reason},
        )

    if locked:
        security.burn_password_check(current_password)
        with _write(settings, "audit_only") as tx:
            audit_failure(tx, None, "locked")
        raise InvalidCurrentPassword()
    matches, _ = security.verify_password(current_password, checked_hash)
    if not matches:
        # Counts towards lockout, so a stolen access token cannot be used to guess.
        with _write(settings, "login_failure") as tx:
            target = tx.get(User, user_id)
            assert target is not None
            _register_failure(tx, settings, target, now(), client_ip)
            audit_failure(tx, target, "wrong_current_password")
        raise InvalidCurrentPassword()
    problems = security.password_problems(new_password, username=username)
    if new_password == current_password:
        problems.append("must be different from the current password")
    if problems:
        with _write(settings, "audit_only") as tx:
            audit_failure(tx, None, "policy")
        raise WeakPassword(problems)

    new_hash = security.hash_password(new_password)  # Argon2, before the write lock
    changed = False
    issued: IssuedSession | None = None
    with _write(settings, "password_change", inventory.password_change_ops(user_id)) as tx:
        at = now()
        target = tx.get(User, user_id)
        if target is None or target.password_hash != checked_hash:
            audit_failure(tx, target, "credentials_changed")
            changed = True
        else:
            target.password_hash = new_hash
            target.password_changed_at = at
            target.must_change_password = False
            target.failed_login_count = 0
            revoked = _revoke_all_for_user(tx, target.id, at)
            issued, _row = _issue(tx, settings, target, at=at)
            audit.record(
                tx,
                action="auth.password_change",
                outcome="success",
                user_id=target.id,
                username=target.username,
                target_type="user",
                target_id=str(target.id),
                client_ip=client_ip,
                details={"revoked_count": revoked},
            )
    if changed or issued is None:
        raise CredentialsChanged()
    return issued


# --- Account creation (used by the create-admin command) ---------------------


class UserExists(Exception):
    pass


def create_user(
    settings: Settings,
    *,
    username: str,
    password: str,
    role: str,
    must_change_password: bool,
    via: str,
) -> User:
    """Validate and create an account (class create_admin). Raises ValueError,
    WeakPassword or UserExists."""
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    normalized = security.check_username(username)
    problems = security.password_problems(password, username=normalized)
    if problems:
        raise WeakPassword(problems)
    password_hash = security.hash_password(password)
    with _write(settings, "create_admin") as tx:
        if _find_user(tx, normalized) is not None:
            raise UserExists(normalized)
        at = now()
        user = User(
            username=normalized,
            password_hash=password_hash,
            role=role,
            is_active=True,
            must_change_password=must_change_password,
            failed_login_count=0,
            password_changed_at=at,
            created_at=at,
            updated_at=at,
        )
        tx.add(user)
        tx.flush()
        audit.record(
            tx,
            action="user.create",
            outcome="success",
            target_type="user",
            target_id=str(user.id),
            details={"username": normalized, "role": role, "via": via},
        )
    return user


# --- Account administration (stage B8; CLI only, class create_admin) ---------------


class UserNotFound(Exception):
    pass


class LastAdmin(Exception):
    """The change would leave no active admin account."""


@dataclass(frozen=True)
class AccountChange:
    user: User
    changed: bool
    sessions_revoked: int


_session_scope = contextmanager(session_scope)


def _read_session(settings: Settings) -> AbstractContextManager[Session]:
    """A session on the application engine, which refuses every write."""
    return _session_scope(get_engine(settings))


def _active_admins(session: Session) -> int:
    return len(list(session.scalars(
        select(User.id).where(User.role == "admin", User.is_active.is_(True)))))


def update_account(
    settings: Settings,
    username: str,
    *,
    role: str | None = None,
    active: bool | None = None,
    temporary_password: str | None = None,
    via: str = "cli",
) -> AccountChange:
    """Change one account's role, active flag or password (class create_admin).

    * Deactivating an account or setting a temporary password ends every active
      session of it; a temporary password also sets ``must_change_password`` and clears
      the lockout. A role change takes effect on the next request (roles are read from
      the database on every request) and keeps the sessions.
    * Refused if it would leave no active admin.
    * A request that changes nothing writes nothing.
    Raises UserNotFound, LastAdmin, ValueError or WeakPassword."""
    if role is not None and role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    normalized = security.check_username(username)
    new_hash: str | None = None
    if temporary_password is not None:
        problems = security.password_problems(temporary_password, username=normalized)
        if problems:
            raise WeakPassword(problems)
        new_hash = security.hash_password(temporary_password)
    with _read_session(settings) as probe:
        found = _find_user(probe, normalized)
        if found is None:
            raise UserNotFound(normalized)
        user_id = found.id
        if (role is None or role == found.role) and \
                (active is None or active == found.is_active) and new_hash is None:
            return AccountChange(found, False, 0)
    with _write(settings, "create_admin", inventory.account_update_ops(user_id)) as tx:
        user = tx.get(User, user_id)
        if user is None:
            raise UserNotFound(normalized)
        at = now()
        before = {"role": user.role, "is_active": user.is_active}
        if role is not None:
            user.role = role
        if active is not None:
            user.is_active = active
        if user.role != "admin" or not user.is_active:
            tx.flush()
            if _active_admins(tx) == 0:
                raise LastAdmin()
        revoked = 0
        if new_hash is not None:
            user.password_hash = new_hash
            user.must_change_password = True
            user.password_changed_at = at
            user.failed_login_count = 0
            user.locked_until = None
        if new_hash is not None or active is False:
            revoked = _revoke_all_for_user(tx, user.id, at)
        user.updated_at = at
        audit.record(
            tx,
            action="user.update",
            outcome="success",
            target_type="user",
            target_id=str(user.id),
            details={"username": normalized, "via": via, "before": before,
                     "after": {"role": user.role, "is_active": user.is_active},
                     "reset_required": new_hash is not None,
                     "logins_ended": revoked},
        )
        tx.flush()
        return AccountChange(user, True, revoked)


def list_accounts(settings: Settings) -> list[User]:
    """Every account, by username (read only).

    Offline (CLI ``list-users``): it reads through ``readonly.connect`` (``mode=ro``,
    ``query_only``), not the application engine. A read-write connection that closes
    last would checkpoint a leftover -wal into the main file and delete the -wal and
    -shm. Call it inside ``readonly.offline_view`` to change no file at all.
    """
    from ..db.migrate import sqlite_file

    path = sqlite_file(settings.database_url)
    if path is None:  # pragma: no cover - SQLite is the only supported target
        with _read_session(settings) as session:
            rows = list(session.scalars(select(User).order_by(User.username)))
            for row in rows:
                session.expunge(row)
            return rows
    from ..db import readonly

    engine = readonly.engine(path)
    try:
        with Session(engine) as session:
            rows = list(session.scalars(select(User).order_by(User.username)))
            for row in rows:
                session.expunge(row)
            return rows
    finally:
        engine.dispose()
