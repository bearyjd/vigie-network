"""Sign-in, session and collector routes for the web page, wired from create_app.

With sign-in off, the four /session routes answer `signin_off` and there is no collector
list. None of these routes is in the committed API description: only the page calls them.
Nothing here logs or answers with anything the sign-in request carried.
"""

import json
import logging
import sqlite3
from collections.abc import Callable
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Request, Response
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException
from starlette.requests import ClientDisconnect
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vigie_api import monitoring, tokens, ui_access
from vigie_api.errors import ApiError, envelope
from vigie_api.ui_login import UiLogin
from vigie_api.ui_sessions import Session
from vigie_api.ui_signin import Blocked

SIGNIN_BODY_BYTES = 8192
_FIELDS = ("username", "password", "code")
_SESSION_ROUTES = (
    ("POST", "/session"),
    ("GET", "/session"),
    ("DELETE", "/session"),
    ("POST", "/session/activity"),
)
_SESSION_PATHS = frozenset(path for _, path in _SESSION_ROUTES)
# with sign-in off, every other spelling stays "not found", as before these routes existed
_UNCACHED_PATHS = frozenset({*_SESSION_PATHS, "/collectors"})  # with sign-in on, any method
_BESIDE_PATHS = (*_SESSION_PATHS, *(f"{path}/" for path in _SESSION_PATHS))
# a browser drops or replaces a __Host- cookie only when these are all given
_COOKIE_FLAGS: dict[str, Any] = {
    "path": "/",
    "secure": True,
    "httponly": True,
    "samesite": "strict",
}
LOG = logging.getLogger("vigie_api")


class NoStore:
    """No cache may keep a session route's response, refusals made before it included.

    With `exact` (sign-in off), only the four (method, path) pairs that exist are covered.
    With sign-in on, the session paths and /collectors are covered, whatever the method.
    """

    def __init__(self, app: ASGIApp, exact: bool) -> None:
        self.app, self.exact = app, exact

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path")
        covered = (
            (scope.get("method"), path) in _SESSION_ROUTES
            if self.exact
            else path in _UNCACHED_PATHS
        )
        if scope["type"] != "http" or not covered:
            await self.app(scope, receive, send)
            return

        async def uncached(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, uncached)


class _NotFound:
    """Answers what an unregistered path answers. An ASGI app, so it takes every method."""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        raise HTTPException(404, "Not Found")


def _unreadable() -> ApiError:
    return ApiError(422, "invalid_request", "send username, password and code as text")


async def _read_body(request: Request) -> bytes:
    """The body, refused as soon as it passes SIGNIN_BODY_BYTES."""
    body = bytearray()
    try:
        async for chunk in request.stream():
            if len(body) + len(chunk) > SIGNIN_BODY_BYTES:
                raise ApiError(413, "payload_too_large", "request body too large")
            body.extend(chunk)
    except ClientDisconnect:
        raise _unreadable() from None
    return bytes(body)


def _no_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """A JSON object, refused if a key repeats: two readers could pick different values."""
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("repeated key")
    return dict(pairs)


def _credentials(body: bytes) -> tuple[str, str, str]:
    """Username, password and code from a JSON object holding exactly those, all text."""
    try:
        value = json.loads(body, object_pairs_hook=_no_repeats)
    except (ValueError, RecursionError):
        raise _unreadable() from None  # the parser's error holds the whole body
    if not isinstance(value, dict) or value.keys() != set(_FIELDS):
        raise _unreadable()
    username, password, code = (value[name] for name in _FIELDS)
    if not all(isinstance(text, str) for text in (username, password, code)):
        raise _unreadable()
    return username, password, code


async def _checked_username(login: UiLogin, request: Request) -> str:
    """Who the request signs in as. ApiError for every request that signs nobody in."""
    ui_access.check_origin(request)
    if "authorization" in request.headers:
        raise ApiError(403, "forbidden", "sign in without a token")
    username, password, code = _credentials(await _read_body(request))
    source = request.client.host if request.client else "unknown"
    try:
        result = await run_in_threadpool(login.signin.attempt, source, username, password, code)
    except Exception as exc:  # its message or traceback could quote what was sent
        LOG.error("sign-in error from %s: %s", source, type(exc).__name__)
        raise ApiError(500, "internal_error", "internal error") from None
    if isinstance(result, Blocked):
        retry = {"Retry-After": str(result.retry_after)}
        raise ApiError(429, "rate_limited", "too many requests", retry)
    if result is None:
        LOG.warning("sign-in failed from %s", source)  # never what was sent
        raise ApiError(401, "signin_failed", "wrong username, password or code")
    return result.username


def _view(session: Session) -> dict[str, str]:
    return {"username": session.username, "session_key": session.key}


def _install_sign_in(app: FastAPI, login: UiLogin) -> None:
    # takes no body model, so no validation error can ever quote what was sent
    @app.post("/session", include_in_schema=False)
    async def sign_in(request: Request, response: Response) -> dict[str, Any]:
        username = await _checked_username(login, request)
        login.sessions.end(request.cookies.get(ui_access.COOKIE, ""))
        session_id, session = login.sessions.create(username)
        response.set_cookie(ui_access.COOKIE, session_id, **_COOKIE_FLAGS)
        return envelope(_view(session))


def _install_signed_in(
    app: FastAPI, login: UiLogin, authenticate: Callable[..., Any], get_inv: Callable[..., Any]
) -> None:
    def signed_in(
        request: Request, _: Annotated[tokens.Principal, Depends(authenticate)]
    ) -> Session:
        session = getattr(request.state, "session", None)  # a token request has none
        if session is None:
            raise ApiError(403, "forbidden", "only a signed-in web page may do this")
        return session

    SignedIn = Annotated[Session, Depends(signed_in)]

    @app.get("/session", include_in_schema=False)
    def session_status(session: SignedIn) -> dict[str, Any]:
        return envelope(_view(session))

    @app.delete("/session", include_in_schema=False)
    def sign_out(request: Request, response: Response, _: SignedIn) -> dict[str, Any]:
        login.sessions.end(request.cookies.get(ui_access.COOKIE, ""))
        response.delete_cookie(ui_access.COOKIE, **_COOKIE_FLAGS)
        return envelope()

    @app.post("/session/activity", include_in_schema=False)
    def session_activity(_: SignedIn) -> dict[str, Any]:
        return envelope()  # authenticating already extended it, if the input header was sent

    @app.get("/collectors", include_in_schema=False)
    def collectors(
        _: SignedIn,  # first: who may ask is settled before the inventory is opened
        inv: Annotated[sqlite3.Connection, Depends(get_inv)],
    ) -> dict[str, Any]:
        names = monitoring.reporting_collectors(inv)
        return envelope([{"collector_id": name} for name in names])


def _install_off(app: FastAPI) -> None:
    def signin_off() -> None:
        raise ApiError(404, "signin_off", "sign-in is off")

    for method, path in _SESSION_ROUTES:
        app.add_api_route(path, signin_off, methods=[method], include_in_schema=False)
    for path in _BESIDE_PATHS:  # after the exact routes, which match first; all methods
        app.add_route(path, _NotFound(), include_in_schema=False)


def install(
    app: FastAPI,
    login: UiLogin | None,
    authenticate: Callable[..., Any],
    get_inv: Callable[..., Any],
) -> None:
    app.add_middleware(NoStore, exact=login is None)
    if login is None:
        _install_off(app)
        return
    _install_sign_in(app, login)
    _install_signed_in(app, login, authenticate, get_inv)
