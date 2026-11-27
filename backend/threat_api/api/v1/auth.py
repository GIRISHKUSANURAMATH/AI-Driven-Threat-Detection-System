"""Authentication endpoints.

    POST /auth/login            form fields username, password -> access token + refresh cookie
    POST /auth/refresh          refresh cookie -> new access token + new refresh cookie
                                (rate-limited per client address and per user)
    POST /auth/logout           ends the session the refresh cookie belongs to (the
                                access token is optional, so it works after expiry)
    GET  /auth/me               the signed-in user
    POST /auth/change-password  current + new password -> new session, all others ended

The access token is returned in the response body and sent back by the client in
``Authorization: Bearer ...``. The refresh token is only ever in an HttpOnly,
SameSite=Strict cookie scoped to /api/v1/auth, so page scripts cannot read it and
other sites cannot make the browser send it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from ...config import Settings
from ...core.errors import AppError, error_response
from ...db.models import User
from ...schemas.auth import (
    MAX_PASSWORD_INPUT,
    ChangePasswordRequest,
    TokenResponse,
    UserResponse,
)
from ...services import auth as auth_service
from ...services.auth import IssuedSession
from ..deps import (
    API_PREFIX,
    authenticated_user,
    client_ip,
    get_db,
    get_settings_dep,
    optional_user,
)

router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_COOKIE = "threat_refresh"
REFRESH_COOKIE_PATH = f"{API_PREFIX}/auth"


class OriginNotAllowed(AppError):
    def __init__(self) -> None:
        super().__init__(403, "origin_not_allowed", "Requests from this origin are not allowed.")


class TooManyAttempts(AppError):
    def __init__(self, retry_after: str) -> None:
        super().__init__(
            429,
            "too_many_requests",
            "Too many attempts. Wait and try again.",
            headers={"Retry-After": retry_after},
        )


def _check_origin(request: Request, settings: Settings) -> None:
    """Refuse cookie-carrying requests sent by a page from an unknown origin.

    Browsers send Origin on POST requests. Allowed: the configured dashboard
    origins and the API's own origin (the development /docs page). Requests
    without Origin (command-line tools) are not affected.
    """
    origin = request.headers.get("origin")
    if origin is None:
        return
    origin = origin.rstrip("/")
    own_origin = f"{request.url.scheme}://{request.headers.get('host', '')}"
    if origin not in settings.cors_origins and origin != own_origin:
        raise OriginNotAllowed()


def _limit(request: Request, key: str) -> None:
    retry = request.app.state.login_limiter.hit(key)
    if retry is not None:
        raise TooManyAttempts(request.app.state.login_limiter.retry_after_header(retry))


def _limit_refresh(request: Request, limiter_name: str, key: str) -> None:
    """Refresh rate limits: "refresh-ip:<address>" on the address limiter and
    "refresh-user:<user id>" on the per-user limiter. The refresh token itself (or
    its hash) is never part of a key."""
    limiter = getattr(request.app.state, limiter_name)
    retry = limiter.hit(key)
    if retry is not None:
        raise TooManyAttempts(limiter.retry_after_header(retry))


def _set_refresh_cookie(
    response: Response, settings: Settings, token: str, expires_at: datetime
) -> None:
    max_age = max(int((expires_at - auth_service.now()).total_seconds()), 0)
    response.set_cookie(
        REFRESH_COOKIE,
        token,
        max_age=max_age,
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        secure=settings.refresh_cookie_secure,
        samesite="strict",
    )


def _clear_refresh_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        REFRESH_COOKIE,
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        secure=settings.refresh_cookie_secure,
        samesite="strict",
    )


def _token_response(response: Response, settings: Settings, issued: IssuedSession) -> TokenResponse:
    _set_refresh_cookie(response, settings, issued.refresh_token, issued.refresh_expires_at)
    return TokenResponse(
        access_token=issued.access_token,
        expires_in=issued.expires_in,
        must_change_password=issued.user.must_change_password,
    )


@router.post("/login", response_model=TokenResponse)
def login(
    request: Request,
    response: Response,
    username: Annotated[str, Form(min_length=1, max_length=64)],
    password: Annotated[str, Form(min_length=1, max_length=MAX_PASSWORD_INPUT)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    db: Annotated[Session, Depends(get_db)],
) -> TokenResponse:
    """Sign in with a username and password (form-encoded, OAuth2 password style)."""
    _check_origin(request, settings)
    ip = client_ip(request)
    _limit(request, f"login:{ip}")
    issued = auth_service.login(db, settings, username=username, password=password, client_ip=ip)
    return _token_response(response, settings, issued)


@router.post("/refresh", response_model=TokenResponse)
def refresh(
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings_dep)],
    db: Annotated[Session, Depends(get_db)],
) -> TokenResponse | JSONResponse:
    """Exchange the refresh cookie for a new access token and a new refresh cookie."""
    _check_origin(request, settings)
    ip = client_ip(request)
    _limit_refresh(request, "refresh_ip_limiter", f"refresh-ip:{ip}")
    try:
        issued = auth_service.refresh(
            db,
            settings,
            raw_token=request.cookies.get(REFRESH_COOKIE),
            client_ip=ip,
            limit_user=lambda user_id: _limit_refresh(
                request, "refresh_user_limiter", f"refresh-user:{user_id}"
            ),
        )
    except auth_service.InvalidRefreshToken as exc:
        failed = error_response(exc.status_code, exc.code, exc.message)
        _clear_refresh_cookie(failed, settings)
        return failed
    return _token_response(response, settings, issued)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings_dep)],
    db: Annotated[Session, Depends(get_db)],
    access_user: Annotated[User | None, Depends(optional_user)],
) -> Response:
    """End this login session using the refresh cookie, even if the access token expired.

    The access token is optional. A request with neither a known refresh cookie nor
    a valid access token is refused with 401. An access token that was already issued
    stays valid until it expires (at most 15 minutes).
    """
    _check_origin(request, settings)
    revoked = auth_service.logout(
        db,
        settings,
        raw_token=request.cookies.get(REFRESH_COOKIE),
        access_user=access_user,
        client_ip=client_ip(request),
    )
    if revoked is None:
        refused = error_response(
            401,
            "not_authenticated",
            "Sign in to continue.",
            headers={"WWW-Authenticate": "Bearer"},
        )
        _clear_refresh_cookie(refused, settings)
        return refused
    done = Response(status_code=status.HTTP_204_NO_CONTENT)
    _clear_refresh_cookie(done, settings)
    return done


@router.get("/me", response_model=UserResponse)
def me(user: Annotated[User, Depends(authenticated_user)]) -> UserResponse:
    return UserResponse.model_validate(user)


@router.post("/change-password", response_model=TokenResponse)
def change_password(
    request: Request,
    response: Response,
    body: ChangePasswordRequest,
    settings: Annotated[Settings, Depends(get_settings_dep)],
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(authenticated_user)],
) -> TokenResponse:
    """Change your own password. Every other session is ended; a new one is returned."""
    _check_origin(request, settings)
    _limit(request, f"password:{user.id}")
    issued = auth_service.change_password(
        db,
        settings,
        user=user,
        current_password=body.current_password,
        new_password=body.new_password,
        client_ip=client_ip(request),
    )
    return _token_response(response, settings, issued)
