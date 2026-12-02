"""What a web UI session may do, and which requests are refused as forged."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import Request
from fastapi.routing import APIRoute
from incident_helpers import audits, decisions, post, until
from starlette.routing import Mount
from ui_login_helpers import (  # noqa: F401
    COOKIE_NAME,
    ORIGIN,
    UiEnv,
    cookie,
    env,
    reading,
    running,
    sign_in_directly,
)

from vigie_api import tokens, ui_access
from vigie_api.errors import ApiError
from vigie_api.ui_login import UiLogin
from vigie_api.ui_sessions import SessionStore

EXPECTED_ALLOWED = {
    ("GET", "/coverage"),
    ("GET", "/probes"),
    ("GET", "/devices"),
    ("GET", "/devices/{device_id}"),
    ("GET", "/devices/{device_id}/activity"),
    ("GET", "/incidents"),
    ("GET", "/incidents/{incident_id}"),
    ("GET", "/events"),
    ("GET", "/collectors"),
    ("GET", "/session"),
    ("POST", "/incidents/{incident_id}/snooze"),
    ("POST", "/incidents/{incident_id}/{action}"),
    ("POST", "/session/activity"),
    ("DELETE", "/session"),
}
SESSION_ONLY_PATHS = {"/collectors", "/session", "/session/activity"}
PAGE_READS = {
    "/coverage": {"collector_id": "c1"},
    "/probes": {},
    "/devices": {},
    "/devices/{device_id}": {},
    "/devices/{device_id}/activity": {"collector_id": "c1"},
    "/incidents": {"collector_id": "c1"},
    "/incidents/{incident_id}": {"collector_id": "c1"},
    "/events": {},
}
UNAUTHENTICATED_PATHS = {"/healthz", "/", "/ui"}
SIGN_IN = ("POST", "/session")
BODY = b'{"expected_version": 0}'


def outcome(response: Any) -> tuple[int, str]:
    return response.status_code, response.json()["error"]["code"]


def audit_log(env: UiEnv) -> list[dict[str, Any]]:
    return [dict(row) for row in env.ov.execute("SELECT * FROM audit_log ORDER BY seq")]


def assert_nothing_written(env: UiEnv) -> None:
    assert decisions(env) == []
    assert audits(env) == []


def decide(env: UiEnv, headers: dict[str, Any], action: str = "acknowledge", body=None):
    return post(env, "inc1", action, body, headers=headers, auth=False)


def send_raw(env: UiEnv, headers: dict[str, Any], content: Any, method: str = "POST"):
    return env.client.request(
        method,
        "/incidents/inc1/acknowledge",
        params={"collector_id": "c1"},
        content=content,
        headers=headers,
    )


def read_devices(env: UiEnv, headers: dict[str, Any]):
    return env.client.get("/devices", headers=headers)


def registered(env: UiEnv) -> set[tuple[str, str]]:
    return {
        (method, route.path)
        for route in env.client.app.routes
        if isinstance(route, APIRoute)
        for method in route.methods
    }


# --- the allow list ---


def test_session_reads_each_page_route(env: UiEnv) -> None:
    listed = {path for method, path in ui_access.ALLOWED if method == "GET"}
    assert set(PAGE_READS) == listed - SESSION_ONLY_PATHS
    headers, _ = sign_in_directly(env, "alice")
    for path, query in PAGE_READS.items():
        url = path.format(device_id="d1", incident_id="inc1")
        result = env.client.get(url, params=query, headers=reading(headers))
        assert result.status_code == 200, (path, result.text)


def test_every_other_route_refuses_a_session(env: UiEnv) -> None:
    headers, _ = sign_in_directly(env, "alice")
    before = audit_log(env)
    refused: set[tuple[str, str]] = set()
    for route in env.client.app.routes:
        if not isinstance(route, APIRoute):  # only the static page files may be anything else
            assert isinstance(route, Mount) and route.path == "/ui", route
            continue
        for method in route.methods:
            pair = (method, route.path)
            if pair in ui_access.ALLOWED or pair == SIGN_IN or route.path in UNAUTHENTICATED_PATHS:
                continue
            url = re.sub(r"\{[^}]+\}", "x", route.path)
            body = None if method == "GET" else {}
            result = env.client.request(method, url, json=body, headers=headers)
            assert result.status_code == 403, (pair, result.text)
            assert result.json()["error"]["code"] == "forbidden", pair
            refused.add(pair)
    assert {
        ("PATCH", "/devices/{device_id}"),
        ("POST", "/devices/{device_id}/evidence-pack"),
        ("PUT", "/devices/{device_id}/essential"),
        ("GET", "/suggestions"),
    } <= refused
    assert audit_log(env) == before


def test_allow_list_names_real_routes(env: UiEnv) -> None:
    assert ui_access.ALLOWED == EXPECTED_ALLOWED
    assert ui_access.ALLOWED <= registered(env)


# --- decisions made by a session ---


def test_decision_is_stored_under_the_user_and_shown_as_app(env: UiEnv) -> None:
    headers, _ = sign_in_directly(env, "alice")
    steps = (
        ("acknowledge", {}),
        ("snooze", {"until": until(3600)}),
        ("mark-expected", {}),
        ("clear", {}),
    )
    for version, (action, extra) in enumerate(steps):
        result = decide(env, headers, action, {"expected_version": version, **extra})
        assert result.status_code == 200, (action, result.text)
        assert result.json()["data"]["decided_by"] == "app"
        assert decisions(env)[0]["decided_by"] == "app:ui.alice"
        read = env.client.get(
            "/incidents/inc1", params={"collector_id": "c1"}, headers=reading(headers)
        )
        review = read.json()["data"]["review"]
        assert (review is None) if action == "clear" else (review["decided_by"] == "app")
        assert "ui.alice" not in read.text
    assert [row["principal"] for row in audits(env)] == ["app:ui.alice"] * len(steps)
    feed = env.client.get("/events", headers=reading(headers))
    assert "monitoring.incident" in feed.text and "ui.alice" not in feed.text


def test_two_users_do_not_share_receipts(env: UiEnv) -> None:
    alice, _ = sign_in_directly(env, "alice")
    bob, _ = sign_in_directly(env, "bob")
    request_id = {"X-Request-ID": "req-1"}
    first = decide(env, {**alice, **request_id})
    assert first.status_code == 200, first.text
    assert decide(env, {**alice, **request_id}).json() == first.json()  # alice replays
    other = decide(env, {**bob, **request_id})
    assert outcome(other) == (409, "version_conflict")  # judged afresh, not replayed
    assert len(audits(env)) == 1


# --- forged writes ---


def forged_request(headers: dict[str, str], case: str) -> tuple[dict[str, str], Any]:
    typed = {**headers, "Content-Type": "application/json"}

    def without(name: str) -> dict[str, str]:
        return {key: value for key, value in typed.items() if key != name}

    def origin(value: str) -> tuple[dict[str, str], bytes]:
        return {**typed, "Origin": value}, BODY

    cases = {
        "no_origin": (without("Origin"), BODY),
        "null_origin": origin("null"),
        "http_origin": origin("http://testserver"),
        "other_port": origin("https://testserver:8443"),
        "other_host": origin("https://other.example"),
        "longer_host": origin("https://testserver.other.example"),
        "no_ui_header": (without("X-Vigie-UI"), BODY),
        "ui_header_zero": ({**typed, "X-Vigie-UI": "0"}, BODY),
        "text_plain": ({**headers, "Content-Type": "text/plain"}, BODY),
        "form": (
            {**headers, "Content-Type": "application/x-www-form-urlencoded"},
            b"expected_version=0",
        ),
        "no_content_type": (headers, BODY),
        "json_lookalike": ({**headers, "Content-Type": "application/jsonx"}, BODY),
        "chunked_text": ({**headers, "Content-Type": "text/plain"}, iter([BODY])),
    }
    return cases[case]


@pytest.mark.parametrize(
    "case",
    [
        "no_origin",
        "null_origin",
        "http_origin",
        "other_port",
        "other_host",
        "longer_host",
        "no_ui_header",
        "ui_header_zero",
        "text_plain",
        "form",
        "no_content_type",
        "json_lookalike",
        "chunked_text",
    ],
)
def test_forged_write_is_rejected(env: UiEnv, case: str) -> None:
    headers, _ = sign_in_directly(env, "alice")
    sent, content = forged_request(headers, case)
    assert outcome(send_raw(env, sent, content)) == (403, "request_rejected")
    assert_nothing_written(env)


@pytest.mark.parametrize(
    "changed",
    [
        {"Content-Type": "application/json; charset=utf-8"},
        {"Content-Type": "Application/JSON"},
        {"Content-Type": "application/json", "Origin": "HTTPS://TestServer"},
    ],
)
def test_equivalent_spellings_are_accepted(env: UiEnv, changed: dict[str, str]) -> None:
    headers, _ = sign_in_directly(env, "alice")
    result = send_raw(env, {**headers, **changed}, BODY)
    assert result.status_code == 200, result.text


@pytest.mark.parametrize("content", [b"{\xff", b"{"])
def test_forged_write_with_undecodable_body_is_403(env: UiEnv, content: bytes) -> None:
    headers, _ = sign_in_directly(env, "alice")
    typed = {**headers, "Content-Type": "application/json"}
    forged = {key: value for key, value in typed.items() if key != "Origin"}
    assert outcome(send_raw(env, forged, content)) == (403, "request_rejected")
    stale = {**typed, "X-Vigie-Session": "wrong"}
    assert outcome(send_raw(env, stale, content)) == (403, "session_changed")
    assert send_raw(env, typed, content).status_code in (400, 422)  # genuine, but unreadable
    assert_nothing_written(env)


def test_session_patch_with_undecodable_body_is_400_and_writes_nothing(env: UiEnv) -> None:
    # decided: the body is refused before anyone is authenticated, as for a token request
    headers, _ = sign_in_directly(env, "alice")
    before = audit_log(env)
    sent = {**headers, "Content-Type": "application/json", "If-Match": '"0"'}
    result = env.client.patch("/devices/d1", content=b"{\xff", headers=sent)
    assert outcome(result) == (400, "error")
    assert env.ov.execute("SELECT COUNT(*) FROM device_overrides").fetchone()[0] == 0
    assert audit_log(env) == before


@pytest.mark.parametrize("case", ["missing", "empty", "wrong", "other_users", "non_ascii"])
def test_wrong_or_missing_session_key_is_session_changed(env: UiEnv, case: str) -> None:
    headers, _ = sign_in_directly(env, "alice")
    _, bob = sign_in_directly(env, "bob")
    keys = {"empty": "", "wrong": "wrong", "other_users": bob.key, "non_ascii": b"\xff"}
    sent: dict[str, Any] = {k: v for k, v in headers.items() if k != "X-Vigie-Session"}
    if case != "missing":
        sent["X-Vigie-Session"] = keys[case]
    assert outcome(decide(env, sent)) == (403, "session_changed")
    assert_nothing_written(env)


def test_reads_need_no_key_or_origin(env: UiEnv) -> None:
    headers, _ = sign_in_directly(env, "alice")
    assert read_devices(env, reading(headers)).status_code == 200
    foreign = {**reading(headers), "Origin": "https://other.example", "X-Vigie-Session": "wrong"}
    assert read_devices(env, foreign).status_code == 200


def origin_request(headers: dict[str, str], method: str = "DELETE") -> Request:
    raw = [(name.lower().encode(), value.encode()) for name, value in headers.items()]
    return Request({"type": "http", "method": method, "scheme": "https", "headers": raw})


OWN = {"Host": "testserver", "Origin": ORIGIN, "X-Vigie-UI": "1"}


@pytest.mark.parametrize(
    "extra", [{}, {"Content-Length": "0"}, {"Content-Length": "00"}, {"Content-Length": "000"}]
)
def test_a_request_without_a_body_needs_no_content_type(extra: dict[str, str]) -> None:
    ui_access.check_origin(origin_request({**OWN, **extra}))


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "https://", "X-Vigie-UI": "1"},  # no Host
        {"Host": "", "Origin": "https://", "X-Vigie-UI": "1"},
        {**OWN, "Content-Length": "2"},
        {**OWN, "Content-Length": "-1"},
        {**OWN, "Content-Length": "zero"},
        {**OWN, "Transfer-Encoding": "chunked"},
    ],
)
def test_origin_check_refuses(headers: dict[str, str]) -> None:
    with pytest.raises(ApiError) as caught:
        ui_access.check_origin(origin_request(headers))
    assert (caught.value.status, caught.value.code) == (403, "request_rejected")


# --- who is asking ---


def test_missing_unknown_expired_cookie_is_uniform_401_and_never_blocks(
    env: UiEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    expired, _ = sign_in_directly(env, "alice")
    env.now[0] += 1800
    cases = ({}, cookie("unknown"), cookie(""), reading(expired))

    def no_database(*_: Any) -> None:
        raise AssertionError("a cookie request without a session opened a database")

    with monkeypatch.context() as patched:
        patched.setattr("vigie_api.app.open_overrides", no_database)
        seen = set()
        for number in range(200):
            result = read_devices(env, cases[number % len(cases)])
            seen.add((result.status_code, result.text, result.headers["WWW-Authenticate"]))
        assert outcome(decide(env, expired)) == (401, "unauthorized")
    ((status, text, challenge),) = seen
    assert (status, challenge) == (401, "Bearer") and "unauthorized" in text
    bad = read_devices(env, {"Authorization": "Bearer vgt_zz.badsecret"})
    assert bad.status_code == 401  # not 429: nothing above counted against this source
    assert_nothing_written(env)


@pytest.mark.parametrize("value", [b"\xff\xfe", b'"\\377"', b"\xed\xa0\x80"])
def test_non_ascii_cookie_is_401(env: UiEnv, value: bytes) -> None:
    sent = {"Cookie": COOKIE_NAME.encode() + b"=" + value}
    assert outcome(env.client.get("/devices", headers=sent)) == (401, "unauthorized")


def test_session_works_while_its_source_is_blocked_by_token_failures(tmp_path: Path) -> None:
    with running(tmp_path, rate_limit_per_window=2) as env:
        bad = {"Authorization": "Bearer vgt_zz.badsecret"}
        assert [read_devices(env, bad).status_code for _ in range(3)] == [401, 401, 429]
        headers, _ = sign_in_directly(env, "alice")
        assert read_devices(env, reading(headers)).status_code == 200
        assert decide(env, headers).status_code == 200


@pytest.mark.parametrize("value", ["", "Basic x", "Bearer vgt_zz.badsecret"])
def test_authorization_header_wins_over_cookie(tmp_path: Path, value: str) -> None:
    with running(tmp_path, rate_limit_per_window=2) as env:
        headers, _ = sign_in_directly(env, "alice")
        sent = {**headers, "Authorization": value}
        assert [read_devices(env, sent).status_code for _ in range(3)] == [401, 401, 429]
        assert read_devices(env, reading(headers)).status_code == 200


def test_read_only_token_with_a_session_cookie_cannot_decide(env: UiEnv) -> None:
    headers, _ = sign_in_directly(env, "alice")
    _, token = tokens.create_token(env.ov, "reader", scope="read-only")
    sent = {**headers, "Authorization": f"Bearer {token}"}
    assert outcome(decide(env, sent)) == (403, "forbidden")
    assert_nothing_written(env)


def test_token_requests_unchanged_with_feature_on(env: UiEnv) -> None:
    headers, _ = sign_in_directly(env, "alice")
    assert env.get("/suggestions").status_code == 200  # closed to sessions, open to tokens
    assert read_devices(env, {**reading(headers), **env.auth}).status_code == 200
    assert post(env, "inc1", "acknowledge").status_code == 200  # no Origin or session key
    assert [row["principal"] for row in audits(env)] == ["app:test"]


def test_bearer_and_cookie_together_write_without_session_headers(env: UiEnv) -> None:
    headers, _ = sign_in_directly(env, "alice")
    sent = {**reading(headers), **env.auth}  # no Origin, no X-Vigie-Session
    assert decide(env, sent).status_code == 200
    assert [row["principal"] for row in audits(env)] == ["app:test"]


def test_feature_off_ignores_the_cookie(tmp_path: Path) -> None:
    with running(tmp_path, login=False, rate_limit_per_window=2) as env:
        sent = cookie("anything")
        assert [read_devices(env, sent).status_code for _ in range(3)] == [401, 401, 429]


# --- inactivity ---


@pytest.mark.parametrize("by", ["read", "write"])
def test_input_header_with_key_extends(env: UiEnv, by: str) -> None:
    headers, _ = sign_in_directly(env, "alice")
    env.now[0] += 1000
    active = {**headers, "X-Vigie-Input": "1"}
    result = read_devices(env, active) if by == "read" else decide(env, active)
    assert result.status_code == 200, result.text
    env.now[0] += 1000
    assert read_devices(env, reading(headers)).status_code == 200


@pytest.mark.parametrize("case", ["no_input", "input_zero", "input_without_key", "wrong_key"])
def test_background_reads_do_not_extend(env: UiEnv, case: str) -> None:
    headers, session = sign_in_directly(env, "alice")
    variants = {
        "no_input": {"X-Vigie-Session": session.key},
        "input_zero": {"X-Vigie-Session": session.key, "X-Vigie-Input": "0"},
        "input_without_key": {"X-Vigie-Input": "1"},
        "wrong_key": {"X-Vigie-Session": "wrong", "X-Vigie-Input": "1"},
    }
    env.now[0] += 1000
    assert read_devices(env, {**reading(headers), **variants[case]}).status_code == 200
    env.now[0] += 900
    assert read_devices(env, reading(headers)).status_code == 401


@pytest.mark.parametrize(
    ("method", "path", "extends"),
    [
        ("GET", "/session", False),
        ("POST", "/session/activity", True),
        ("GET", "/devices", True),
    ],
)
def test_asking_for_session_status_never_extends(method: str, path: str, extends: bool) -> None:
    # authorize() alone, so the request is built by hand with its route template
    now = [0.0]
    login = UiLogin(signin=None, sessions=SessionStore(lambda: now[0]))
    session_id, session = login.sessions.create("alice")
    sent = {**OWN, **cookie(session_id), "X-Vigie-Session": session.key, "X-Vigie-Input": "1"}
    request = origin_request(sent, method)
    request.scope["route"] = SimpleNamespace(path=path)
    now[0] = 1000
    principal, found = ui_access.authorize(request, login)
    assert (principal.name, found) == ("app:ui.alice", session)
    now[0] = 1900
    assert (login.sessions.find(session_id) is not None) is extends


# --- rate limit ---


def test_session_rate_limit_is_per_user(tmp_path: Path) -> None:
    with running(tmp_path, rate_limit_per_window=2) as env:
        alice, _ = sign_in_directly(env, "alice")
        bob, _ = sign_in_directly(env, "bob")
        assert [read_devices(env, alice).status_code for _ in range(3)] == [200, 200, 429]
        assert read_devices(env, bob).status_code == 200


def test_session_rate_limit_counts_all_of_a_users_sessions(tmp_path: Path) -> None:
    with running(tmp_path, rate_limit_per_window=2) as env:
        first, _ = sign_in_directly(env, "alice")
        second, _ = sign_in_directly(env, "alice")
        assert [read_devices(env, first).status_code for _ in range(2)] == [200, 200]
        assert read_devices(env, second).status_code == 429
