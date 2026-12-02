"""What a web UI session may do, and the checks that refuse a forged request.

With sign-in on, a request without an Authorization header is a session request. It reaches
only the (method, route template) pairs in ALLOWED; every other route refuses it. A change
also needs the page's own origin, its custom header and the session's key.
"""

from __future__ import annotations

import hmac

from fastapi import Request
from starlette.datastructures import Headers

from vigie_api import tokens
from vigie_api.errors import ApiError
from vigie_api.ui_login import UiLogin
from vigie_api.ui_sessions import Session

COOKIE = "__Host-vigie_session"
UI_HEADER, SESSION_HEADER, INPUT_HEADER = "x-vigie-ui", "x-vigie-session", "x-vigie-input"
_STATUS = ("GET", "/session")  # asking whether a session is alive never extends it
_SIGN_OUT = ("DELETE", "/session")
_READ_METHODS = frozenset({"GET", "HEAD"})  # need no origin or session key
ALLOWED: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/coverage"),
        ("GET", "/probes"),
        ("GET", "/devices"),
        ("GET", "/devices/{device_id}"),
        ("GET", "/devices/{device_id}/activity"),
        ("GET", "/incidents"),
        ("GET", "/incidents/{incident_id}"),
        ("GET", "/events"),
        ("GET", "/collectors"),
        _STATUS,
        ("POST", "/incidents/{incident_id}/snooze"),
        ("POST", "/incidents/{incident_id}/{action}"),
        ("POST", "/session/activity"),
        _SIGN_OUT,
    }
)


def _route(request: Request) -> tuple[str, str]:
    """The method and the template of the matched route, never the path the caller wrote."""
    return request.method, request.scope["route"].path


def is_sign_out(request: Request) -> bool:
    return _route(request) == _SIGN_OUT


def _has_body(headers: Headers) -> bool:
    """Whether the request declares a body; a length that is not a number counts as one."""
    if "transfer-encoding" in headers:
        return True
    declared = headers.get("content-length", "0")
    digits = declared.strip()
    return not (digits.isascii() and digits.isdigit() and int(digits) == 0)


def check_origin(request: Request) -> None:
    """Refuse a change that the page served from this scheme, host and port did not send."""
    headers = request.headers
    host = headers.get("host", "")
    own = f"{request.scope['scheme']}://{host}"
    has_body = _has_body(headers)
    media_type = headers.get("content-type", "").partition(";")[0].strip()
    if (
        not host
        or headers.get("origin", "").lower() != own.lower()
        or headers.get(UI_HEADER) != "1"
        or (has_body and media_type.lower() != "application/json")
    ):
        raise ApiError(403, "request_rejected", "request refused")


def _has_key(request: Request, session: Session) -> bool:
    # bytes: compare_digest raises on non-ASCII text, and a header may hold any byte
    sent = request.headers.get(SESSION_HEADER, "").encode("utf-8", "surrogateescape")
    return hmac.compare_digest(sent, session.key.encode("utf-8", "surrogateescape"))


def authorize(request: Request, login: UiLogin) -> tuple[tokens.Principal, Session] | None:
    """Who a session request acts as. None without a live session; ApiError 403 if refused."""
    session_id = request.cookies.get(COOKIE, "")
    session = login.sessions.find(session_id)
    if session is None:
        return None
    route = _route(request)
    if route not in ALLOWED:
        raise ApiError(403, "forbidden", "a signed-in web page may not do this")
    keyed = _has_key(request, session)
    if request.method not in _READ_METHODS:
        check_origin(request)
        if not keyed:
            raise ApiError(403, "session_changed", "the signed-in session has changed")
    if keyed and route != _STATUS and request.headers.get(INPUT_HEADER) == "1":
        login.sessions.touch(session_id)
    # a token id cannot contain a dot, so this name cannot collide with a token
    return tokens.Principal(f"ui.{session.username}", tokens.SCOPE_APP), session
