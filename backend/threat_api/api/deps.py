"""Request dependencies: settings, database session, current user and role checks.

Authorisation is decided on the server for every request:

* the access token must be valid (signature, HS256 only, issuer, audience, expiry);
* the user is loaded from the database on every request, so a deactivated user,
  a changed role or a changed password takes effect immediately;
* the role in the token is never trusted; the stored role is compared with the
  route's minimum role (viewer < analyst < admin);
* a user who must change their password can only reach the routes that let them
  do that (me, change-password, logout).

Each protected route uses exactly one of ``authenticated_user`` (any signed-in user,
including one with a pending password change) or ``require_role(...)``. Routes
without either must be listed in ``PUBLIC_ROUTES``; a test enforces this.
"""

from __future__ import annotations

from collections.abc import Callable, Generator
from functools import cache
from typing import Annotated, Any

from fastapi import Depends, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from ..config import Settings
from ..core import security
from ..core.errors import AppError
from ..db.models import User
from ..db.session import get_engine, session_scope
from ..inference.provider import ModelProvider
from ..services import audit

API_PREFIX = "/api/v1"

ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2}

# (method, path) of routes that need no sign-in. Everything else must declare a role.
PUBLIC_ROUTES = frozenset(
    {
        ("GET", f"{API_PREFIX}/health"),
        ("POST", f"{API_PREFIX}/auth/login"),
        # Authenticated by the refresh cookie instead of an access token.
        ("POST", f"{API_PREFIX}/auth/refresh"),
        # Ends the session named by the refresh cookie; works after the access token
        # has expired. With neither a known cookie nor a valid token it answers 401.
        ("POST", f"{API_PREFIX}/auth/logout"),
    }
)

# auto_error=False: a missing token gets this API's own error format.
_bearer = OAuth2PasswordBearer(tokenUrl=f"{API_PREFIX}/auth/login", auto_error=False)


def get_settings_dep(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_db(
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> Generator[Session, None, None]:
    yield from session_scope(get_engine(settings))


def get_model_provider(request: Request) -> ModelProvider:
    """The application's model provider (loaded once at start-up; see main.lifespan)."""
    provider: ModelProvider = request.app.state.model_provider
    return provider


def client_ip(request: Request) -> str | None:
    """The direct peer address. Proxy headers are not trusted (there is no proxy)."""
    return request.client.host if request.client else None


class NotAuthenticated(AppError):
    def __init__(self) -> None:
        super().__init__(
            401,
            "not_authenticated",
            "Sign in to continue.",
            headers={"WWW-Authenticate": "Bearer"},
        )


class InvalidToken(AppError):
    def __init__(self) -> None:
        super().__init__(
            401,
            "invalid_token",
            "The access token is invalid or has expired.",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )


class PasswordChangeRequired(AppError):
    def __init__(self) -> None:
        super().__init__(
            403, "password_change_required", "Change your password before continuing."
        )


class Forbidden(AppError):
    def __init__(self) -> None:
        super().__init__(403, "forbidden", "You do not have permission to do this.")


def _load_user(token: str | None, settings: Settings, db: Session) -> User:
    if not token:
        raise NotAuthenticated()
    try:
        claims = security.decode_access_token(
            token,
            secret=settings.require_jwt_secret(),
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
        )
    except security.TokenError:
        raise InvalidToken() from None
    user = db.get(User, claims.user_id)
    if user is None or not user.is_active:
        raise InvalidToken()
    if security.password_marker(user.password_changed_at) != claims.password_changed:
        raise InvalidToken()  # issued before the latest password change
    return user


def authenticated_user(
    request: Request,
    token: Annotated[str | None, Depends(_bearer)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    """Any signed-in, active user, including one who must still change their password."""
    user = _load_user(token, settings, db)
    request.state.user = user
    return user


authenticated_user.access_role = "viewer"  # type: ignore[attr-defined]
authenticated_user.allows_pending_password_change = True  # type: ignore[attr-defined]


def optional_user(
    token: Annotated[str | None, Depends(_bearer)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    db: Annotated[Session, Depends(get_db)],
) -> User | None:
    """The access token's user if a valid token was sent, otherwise None. Never refuses.

    Only for routes that authenticate some other way as well (logout's refresh
    cookie). It grants no access by itself and is not an access dependency.
    """
    try:
        return _load_user(token, settings, db)
    except (NotAuthenticated, InvalidToken):
        return None


@cache
def require_role(minimum: str) -> Callable[..., User]:
    """Dependency that admits active users whose stored role is at least ``minimum``."""
    if minimum not in ROLE_RANK:
        raise ValueError(f"unknown role {minimum!r}")

    def dependency(
        request: Request,
        token: Annotated[str | None, Depends(_bearer)],
        settings: Annotated[Settings, Depends(get_settings_dep)],
        db: Annotated[Session, Depends(get_db)],
    ) -> User:
        user = _load_user(token, settings, db)
        request.state.user = user
        if user.must_change_password:
            raise PasswordChangeRequired()
        if ROLE_RANK.get(user.role, -1) < ROLE_RANK[minimum]:
            db.rollback()
            # Stage B6: class audit_only; the request is refused either way, so a write
            # that cannot be admitted is logged rather than turned into another error.
            audit.write_or_log(
                settings,
                action="authz.denied",
                outcome="denied",
                user_id=user.id,
                username=user.username,
                client_ip=client_ip(request),
                details={
                    "method": request.method,
                    "path": request.url.path[:200],
                    "required_role": minimum,
                    "role": user.role,
                },
            )
            raise Forbidden()
        return user

    dependency.__name__ = f"require_{minimum}"
    dependency.access_role = minimum  # type: ignore[attr-defined]
    dependency.allows_pending_password_change = False  # type: ignore[attr-defined]
    return dependency


def route_access(dependant: Any) -> list[tuple[str, bool]]:
    """(role, allows_pending) for every access dependency used by a route (for tests)."""
    found: list[tuple[str, bool]] = []
    for sub in dependant.dependencies:
        call = sub.call
        role = getattr(call, "access_role", None)
        if role is not None:
            found.append((role, bool(getattr(call, "allows_pending_password_change", False))))
        found.extend(route_access(sub))
    return found
