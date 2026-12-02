"""The sign-in, session and collector routes the web page calls."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from incident_helpers import decisions, post
from ui_login_helpers import (  # noqa: F401
    COOKIE_NAME,
    ORIGIN,
    PASSWORD,
    SECRETS,
    SOURCE,
    UiEnv,
    cookie,
    env,
    reading,
    running,
    sign_in_directly,
)

from vigie_api import monitoring, totp, ui_routes

PAGE = {"Origin": ORIGIN, "X-Vigie-UI": "1", "Content-Type": "application/json"}
REFUSAL = {
    "ok": False,
    "data": None,
    "error": {"code": "signin_failed", "message": "wrong username, password or code"},
    "page": None,
}
WRONG_PASSWORD = "wrong horse battery"
BAD_TOKEN = {"Authorization": "Bearer vgt_zz.badsecret"}
SESSION_ROUTES = [
    ("POST", "/session"),
    ("GET", "/session"),
    ("DELETE", "/session"),
    ("POST", "/session/activity"),
]
COOKIE_ATTRIBUTES = {"secure", "httponly", "samesite=strict", "path=/"}


def outcome(response: Any) -> tuple[int, str]:
    return response.status_code, response.json()["error"]["code"]


def code_for(env: UiEnv, username: str = "alice") -> str:
    return totp.hotp(SECRETS[username], totp.time_step(env.now[0]))


def wrong_code(env: UiEnv, username: str = "alice") -> str:
    step = totp.time_step(env.now[0])
    window = {totp.hotp(SECRETS[username], step + offset) for offset in (-1, 0, 1)}
    return next(code for code in ("000000", "111111", "222222", "333333") if code not in window)


def credentials(env: UiEnv, username: str = "alice", **changed: Any) -> dict[str, Any]:
    owner = username if username in SECRETS else "alice"  # a stranger sends a real code
    right = {"username": username, "password": PASSWORD, "code": code_for(env, owner)}
    return {**right, **changed}


def send_sign_in(client: TestClient, body: Any, headers: dict[str, str] = PAGE):
    content = body if not isinstance(body, dict) else json.dumps(body).encode()
    return client.post("/session", content=content, headers=headers)


def sign_in(env: UiEnv, username: str = "alice"):
    result = send_sign_in(env.client, credentials(env, username))
    assert result.status_code == 200, result.text
    return result


def alive(env: UiEnv, session_id: str) -> bool:
    return env.client.app.state.ui_login.sessions.find(session_id) is not None


def no_check(env: UiEnv, monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, ...]]:
    """Replace the sign-in check with a spy; the list stays empty if it is never called."""
    calls: list[tuple[str, ...]] = []
    signin = env.client.app.state.ui_login.signin
    monkeypatch.setattr(signin, "attempt", lambda *args: calls.append(args))
    return calls


def logged(caplog: pytest.LogCaptureFixture) -> str:
    return caplog.text + "\n".join(record.getMessage() for record in caplog.records)


def attributes(set_cookie: str) -> set[str]:
    return {part.strip().lower() for part in set_cookie.split(";")[1:]}


# --- signing in ---


def test_sign_in_sets_the_cookie(env: UiEnv) -> None:
    result = sign_in(env)
    (header,) = result.headers.get_list("set-cookie")
    assert header.startswith(f"{COOKIE_NAME}=")
    assert attributes(header) == COOKIE_ATTRIBUTES  # so no Max-Age, expires or Domain
    session_id = result.cookies[COOKIE_NAME]
    session = env.client.app.state.ui_login.sessions.find(session_id)
    assert result.json() == {
        "ok": True,
        "data": {"username": "alice", "session_key": session.key},
        "error": None,
        "page": None,
    }
    assert session_id not in result.text


def test_signed_in_client_reads_and_decides(env: UiEnv) -> None:
    env.inv.execute("UPDATE collectors SET last_seq=1 WHERE id='c1'")
    key = sign_in(env).json()["data"]["session_key"]
    assert env.client.get("/collectors").json()["data"] == [{"collector_id": "c1"}]
    listed = env.client.get("/incidents", params={"collector_id": "c1"})
    assert [item["id"] for item in listed.json()["data"]] == ["inc1"]
    page = {"Origin": ORIGIN, "X-Vigie-UI": "1", "X-Vigie-Session": key}
    decided = post(env, "inc1", "acknowledge", headers=page, auth=False)
    assert decided.status_code == 200, decided.text
    assert decisions(env)[0]["decided_by"] == "app:ui.alice"
    assert env.client.delete("/session", headers=page).status_code == 200
    assert env.client.get("/incidents", params={"collector_id": "c1"}).status_code == 401


@pytest.mark.parametrize(
    "case",
    [
        "wrong_user",
        "wrong_password",
        "wrong_code",
        "malformed_code",
        "replayed",
        "long_password",
        "not_unicode",
    ],
)
def test_every_refusal_looks_the_same(env: UiEnv, case: str) -> None:
    changed = {
        "wrong_user": {"username": "mallory"},
        "wrong_password": {"password": WRONG_PASSWORD},
        "wrong_code": {"code": wrong_code(env)},
        "malformed_code": {"code": "12ab"},
        "replayed": {},
        "long_password": {"password": "x" * 5000},
        # lone surrogates, which JSON can carry: refused and counted, never a server error
        "not_unicode": {"username": "\ud800", "password": "\udfff" * 12, "code": "\ud800"},
    }[case]
    if case == "replayed":
        sign_in(env)
    result = send_sign_in(env.client, credentials(env, **changed))
    assert (result.status_code, result.json()) == (401, REFUSAL)
    assert set(result.headers) == {"cache-control", "content-length", "content-type"}


def test_failure_log_has_source_and_nothing_secret(
    env: UiEnv, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    bad = credentials(env, "mallory", password=WRONG_PASSWORD)
    assert send_sign_in(env.client, bad).status_code == 401
    assert f"sign-in failed from {SOURCE[0]}" in [r.getMessage() for r in caplog.records]
    good = credentials(env)
    result = send_sign_in(env.client, good)
    assert result.status_code == 200, result.text
    secrets_sent = (
        *bad.values(),
        *good.values(),
        result.cookies[COOKIE_NAME],
        result.json()["data"]["session_key"],
    )
    for secret in secrets_sent:
        assert secret not in logged(caplog)


def test_unexpected_check_error_leaks_nothing(
    env: UiEnv, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def explode(source: str, username: str, password: str, code: str) -> None:
        raise RuntimeError(f"could not check {username} {password} {code}")

    monkeypatch.setattr(env.client.app.state.ui_login.signin, "attempt", explode)
    caplog.set_level(logging.DEBUG)
    sent = credentials(env, "mallory", password=WRONG_PASSWORD)
    result = send_sign_in(env.client, sent)  # an unhandled error would be raised here
    assert outcome(result) == (500, "internal_error")
    assert "set-cookie" not in result.headers
    assert f"sign-in error from {SOURCE[0]}: RuntimeError" in logged(caplog)
    for secret in sent.values():
        assert secret not in logged(caplog) and secret not in result.text


def test_disconnect_while_reading_the_body_leaks_nothing(
    env: UiEnv, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    calls = no_check(env, monkeypatch)
    caplog.set_level(logging.DEBUG)
    partial = json.dumps(credentials(env, password=WRONG_PASSWORD)).encode()
    incoming = [
        {"type": "http.request", "body": partial, "more_body": True},
        {"type": "http.disconnect"},
    ]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return incoming.pop(0)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    headers = {**PAGE, "Host": "testserver", "Transfer-Encoding": "chunked"}
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/session",
        "raw_path": b"/session",
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": SOURCE,
        "server": ("testserver", 443),
    }
    asyncio.run(env.client.app(scope, receive, send))  # raises if the error is not handled
    assert sent[0]["status"] == 422
    assert calls == []
    answered = b"".join(message.get("body", b"") for message in sent).decode()
    assert WRONG_PASSWORD not in answered and WRONG_PASSWORD not in logged(caplog)


def raw_sign_in(env: UiEnv, chunks: list[bytes]) -> int:
    """Send POST /session straight to the app as these body chunks, with no content-length.

    Returns the answer's status.
    """
    incoming = [
        {"type": "http.request", "body": chunk, "more_body": number < len(chunks) - 1}
        for number, chunk in enumerate(chunks)
    ]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return incoming.pop(0)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    headers = {**PAGE, "Host": "testserver", "Transfer-Encoding": "chunked"}
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/session",
        "raw_path": b"/session",
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": SOURCE,
        "server": ("testserver", 443),
    }
    asyncio.run(env.client.app(scope, receive, send))
    return sent[0]["status"]


def test_chunks_are_capped_by_their_total(env: UiEnv, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = no_check(env, monkeypatch)
    body = json.dumps(credentials(env)).encode()
    padded = body + b" " * (9000 - len(body))
    assert 5000 < ui_routes.SIGNIN_BODY_BYTES and 4000 < ui_routes.SIGNIN_BODY_BYTES
    status = raw_sign_in(env, [padded[:5000], padded[5000:]])
    assert status == 413
    assert calls == []


def test_the_check_runs_off_the_event_loop_thread(
    env: UiEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    ran_on: list[int] = []
    signin = env.client.app.state.ui_login.signin
    monkeypatch.setattr(signin, "attempt", lambda *args: ran_on.append(threading.get_ident()))
    body = json.dumps(credentials(env)).encode()
    status = raw_sign_in(env, [body])  # asyncio.run: the loop runs on this thread
    assert status == 401
    assert len(ran_on) == 1
    assert ran_on[0] != threading.get_ident()


def test_sixth_attempt_is_429_with_retry_after(tmp_path: Path) -> None:
    with running(tmp_path, rate_limit_per_window=5) as env:  # the token limit could be hit
        bad = credentials(env, password=WRONG_PASSWORD)
        assert [send_sign_in(env.client, bad).status_code for _ in range(5)] == [401] * 5
        blocked = send_sign_in(env.client, credentials(env))  # even the right ones
        assert outcome(blocked) == (429, "rate_limited")
        assert blocked.headers["Retry-After"] == "300"
        assert "set-cookie" not in blocked.headers
        # token failures are counted apart
        assert env.client.get("/devices", headers=BAD_TOKEN).status_code == 401
        other = TestClient(env.client.app, base_url=ORIGIN, client=("192.0.2.11", 50000))
        assert send_sign_in(other, credentials(env)).status_code == 200


def shaped(**changed: Any) -> bytes:
    return json.dumps(
        {"username": "alice", "password": WRONG_PASSWORD, "code": "123456", **changed}
    ).encode()


BAD_SHAPES = {
    "empty": b"",
    "list": b"[]",
    "null": b"null",
    "unfinished": b"{",
    "not_text": b"\xff",
    "deep": b"[" * 8000,
    "huge_number": b"1" * 5000,
    "missing_key": json.dumps({"username": "alice", "password": WRONG_PASSWORD}).encode(),
    "extra_key": shaped(extra="x"),
    "repeated_key": (b'{"username":"mallory","username":"alice","password":"x","code":"123456"}'),
    "number_code": shaped(code=123456),
    "null_password": shaped(password=None),
    "list_username": shaped(username=["alice"]),
}


@pytest.mark.parametrize("case", list(BAD_SHAPES))
def test_bad_shape_is_422_and_not_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    with running(tmp_path, rate_limit_per_window=5) as env:  # the token limit could be hit
        with monkeypatch.context() as patched:
            calls = no_check(env, patched)
            results = [send_sign_in(env.client, BAD_SHAPES[case]) for _ in range(6)]
        assert calls == []
        assert {outcome(result) for result in results} == {(422, "invalid_request")}
        assert {r.json()["error"]["message"] for r in results} == {
            "send username, password and code as text"
        }
        bad = credentials(env, password=WRONG_PASSWORD)
        assert [send_sign_in(env.client, bad).status_code for _ in range(5)] == [401] * 5
        assert env.client.get("/devices", headers=BAD_TOKEN).status_code == 401


@pytest.mark.parametrize("framing", ["declared", "chunked"])
def test_oversized_body_is_413(env: UiEnv, monkeypatch: pytest.MonkeyPatch, framing: str) -> None:
    calls = no_check(env, monkeypatch)
    body = shaped(password="x" * 9000)
    content = body if framing == "declared" else iter([body[:5000], body[5000:]])
    result = send_sign_in(env.client, content)
    assert ("content-length" in result.request.headers) is (framing == "declared")
    assert outcome(result) == (413, "payload_too_large")
    assert calls == []


@pytest.mark.parametrize(("extra", "status"), [(0, 200), (1, 413)])
def test_body_limit_is_exact(env: UiEnv, extra: int, status: int) -> None:
    body = json.dumps(credentials(env)).encode()
    padded = body + b" " * (ui_routes.SIGNIN_BODY_BYTES - len(body) + extra)
    assert ui_routes.SIGNIN_BODY_BYTES == 8192
    assert send_sign_in(env.client, padded).status_code == status


@pytest.mark.parametrize(
    "changed",
    [
        {"Origin": None},
        {"Origin": "https://other.example"},
        {"X-Vigie-UI": None},
        {"Content-Type": "text/plain"},
    ],
)
def test_forged_sign_in_is_rejected(
    env: UiEnv, monkeypatch: pytest.MonkeyPatch, changed: dict[str, str | None]
) -> None:
    calls = no_check(env, monkeypatch)
    merged = {**PAGE, **changed}
    headers = {name: value for name, value in merged.items() if value is not None}
    result = send_sign_in(env.client, credentials(env), headers)
    assert outcome(result) == (403, "request_rejected")
    assert "set-cookie" not in result.headers
    assert calls == []


@pytest.mark.parametrize("kind", ["valid", "bad", "empty"])
def test_sign_in_with_authorization_is_403(
    env: UiEnv, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    calls = no_check(env, monkeypatch)
    value = {"valid": env.auth["Authorization"], "bad": "Bearer vgt_zz.bad", "empty": ""}[kind]
    result = send_sign_in(env.client, credentials(env), {**PAGE, "Authorization": value})
    assert outcome(result) == (403, "forbidden")
    assert "set-cookie" not in result.headers
    assert calls == []


def test_sign_in_ends_the_previous_session(env: UiEnv) -> None:
    old = sign_in(env, "alice").cookies[COOKIE_NAME]
    second = send_sign_in(env.client, credentials(env, "bob"), {**PAGE, **cookie(old)})
    assert second.status_code == 200, second.text
    new = second.cookies[COOKIE_NAME]
    env.client.cookies.clear()
    assert env.client.get("/session", headers=cookie(old)).status_code == 401
    assert env.client.get("/session", headers=cookie(new)).json()["data"]["username"] == "bob"


def test_failed_sign_in_keeps_the_previous_session(env: UiEnv) -> None:
    old = sign_in(env, "alice").cookies[COOKIE_NAME]
    bad = credentials(env, "bob", password=WRONG_PASSWORD)
    assert send_sign_in(env.client, bad, {**PAGE, **cookie(old)}).status_code == 401
    assert env.client.get("/session").json()["data"]["username"] == "alice"


# --- the session ---


def test_status_returns_name_and_key_and_does_not_extend(env: UiEnv) -> None:
    headers, session = sign_in_directly(env, "alice")
    env.now[0] += 1700
    active = {**headers, "X-Vigie-Input": "1"}
    result = env.client.get("/session", headers=active)
    assert result.json()["data"] == {"username": "alice", "session_key": session.key}
    assert "set-cookie" not in result.headers
    env.now[0] += 200
    assert outcome(env.client.get("/session", headers=active)) == (401, "unauthorized")


def test_sign_out_ends_it_server_side(env: UiEnv) -> None:
    headers, _ = sign_in_directly(env, "alice")
    other, _ = sign_in_directly(env, "alice")
    result = env.client.delete("/session", headers=headers)
    assert (result.status_code, result.json()["data"]) == (200, None)
    (header,) = result.headers.get_list("set-cookie")
    assert header.startswith(f'{COOKIE_NAME}=""')
    assert attributes(header) >= COOKIE_ATTRIBUTES | {"max-age=0"}
    assert env.client.get("/session", headers=reading(headers)).status_code == 401
    assert env.client.get("/session", headers=reading(other)).status_code == 200


@pytest.mark.parametrize(
    ("changed", "code"),
    [
        ({"Origin": None}, "request_rejected"),
        ({"Origin": "https://other.example"}, "request_rejected"),
        ({"X-Vigie-UI": None}, "request_rejected"),
        ({"X-Vigie-Session": "wrong"}, "session_changed"),
        ({"X-Vigie-Session": None}, "session_changed"),
    ],
)
def test_sign_out_needs_key_and_origin(
    env: UiEnv, changed: dict[str, str | None], code: str
) -> None:
    headers, _ = sign_in_directly(env, "alice")
    merged = {**headers, **changed}
    sent = {name: value for name, value in merged.items() if value is not None}
    result = env.client.delete("/session", headers=sent)
    assert outcome(result) == (403, code)
    assert "set-cookie" not in result.headers
    assert env.client.get("/session", headers=reading(headers)).status_code == 200


def test_sign_out_works_when_rate_limited(tmp_path: Path) -> None:
    with running(tmp_path, rate_limit_per_window=1) as env:
        headers, _ = sign_in_directly(env, "alice")
        reads = [env.client.get("/devices", headers=headers).status_code for _ in range(2)]
        assert reads == [200, 429]
        assert env.client.delete("/session", headers=headers).status_code == 200
        assert env.client.get("/devices", headers=headers).status_code == 401


@pytest.mark.parametrize(("sent_input", "status"), [("1", 200), (None, 401)])
def test_activity_extends(env: UiEnv, sent_input: str | None, status: int) -> None:
    headers, _ = sign_in_directly(env, "alice")
    env.now[0] += 1000
    extra = {} if sent_input is None else {"X-Vigie-Input": sent_input}
    result = env.client.post("/session/activity", headers={**headers, **extra})
    assert (result.status_code, result.json()["data"]) == (200, None)
    env.now[0] += 900
    assert env.client.get("/session", headers=reading(headers)).status_code == status


@pytest.mark.parametrize(("method", "path"), [*SESSION_ROUTES[1:], ("GET", "/collectors")])
def test_token_cannot_use_session_routes(env: UiEnv, method: str, path: str) -> None:
    headers, _ = sign_in_directly(env, "alice")
    for sent in (env.auth, {**headers, **env.auth}):
        assert outcome(env.client.request(method, path, headers=sent)) == (403, "forbidden")
    assert env.client.get("/session", headers=reading(headers)).status_code == 200
    anonymous = env.client.request(method, path, headers={"Origin": ORIGIN})
    assert outcome(anonymous) == (401, "unauthorized")


def test_every_session_response_is_not_cached(env: UiEnv) -> None:
    headers, _ = sign_in_directly(env, "alice")
    bad = credentials(env, password=WRONG_PASSWORD)
    results = [
        env.client.get("/session"),  # 401
        env.client.get("/session", headers=env.auth),  # 403 token
        env.client.delete("/session", headers=reading(headers)),  # 403 forged
        env.client.put("/session"),  # 405
        env.client.post("/session/activity", headers=headers),
        env.client.get("/session", headers=headers),
        send_sign_in(env.client, b"{"),  # 422
        send_sign_in(env.client, shaped(password="x" * 9000)),  # 413 from the route
        send_sign_in(env.client, b" " * 20000),  # 413 from the global body limit
        *[send_sign_in(env.client, bad) for _ in range(6)],  # 401 then 429
        env.client.delete("/session", headers=headers),
    ]
    assert {r.status_code for r in results} == {200, 401, 403, 405, 413, 422, 429}
    assert {r.headers.get("cache-control") for r in results} == {"no-store"}
    assert "cache-control" not in env.client.get("/devices", headers=env.auth).headers


def test_a_successful_sign_in_is_not_cached(env: UiEnv) -> None:
    result = sign_in(env)
    assert result.headers.get("cache-control") == "no-store"


def test_new_routes_stay_out_of_the_api_description(env: UiEnv) -> None:
    paths = env.client.app.openapi()["paths"]
    assert not {"/session", "/session/activity", "/collectors"} & set(paths)


# --- collectors ---


def test_collectors_lists_reporting_unrevoked(env: UiEnv) -> None:
    env.inv.execute("UPDATE collectors SET last_seq=3 WHERE id='c1'")
    env.inv.execute("UPDATE collectors SET last_seq=3, revoked=1 WHERE id='c2'")
    env.inv.execute("INSERT INTO collectors(id,key_id) VALUES ('c3','k3')")  # never reported
    headers, _ = sign_in_directly(env, "alice")
    result = env.client.get("/collectors", headers=reading(headers))
    assert result.json()["data"] == [{"collector_id": "c1"}]


def test_collectors_answers_are_not_cached(env: UiEnv) -> None:
    headers, _ = sign_in_directly(env, "alice")
    ok = env.client.get("/collectors", headers=reading(headers))
    anonymous = env.client.get("/collectors")
    token = env.client.get("/collectors", headers=env.auth)
    assert [r.status_code for r in (ok, anonymous, token)] == [200, 401, 403]
    assert {r.headers.get("cache-control") for r in (ok, anonymous, token)} == {"no-store"}


def test_collector_list_is_ordered_and_bounded(env: UiEnv) -> None:
    names = [f"n{number:03d}" for number in range(105)]
    env.inv.executemany(
        "INSERT INTO collectors(id,key_id,last_seq) VALUES (?,'k',1)",
        [(name,) for name in reversed(names)],
    )
    assert monitoring.reporting_collectors(env.inv) == names[:100]


def test_collectors_503_without_inventory(env: UiEnv) -> None:
    headers, _ = sign_in_directly(env, "alice")
    env.settings.inventory_path.unlink()
    result = env.client.get("/collectors", headers=reading(headers))
    assert outcome(result) == (503, "inventory_unavailable")
    # who may ask is settled first
    assert env.client.get("/collectors", headers=env.auth).status_code == 403
    assert env.client.get("/collectors").status_code == 401


# --- sign-in off ---


@pytest.mark.parametrize(("method", "path"), SESSION_ROUTES)
def test_feature_off_says_signin_off(tmp_path: Path, method: str, path: str) -> None:
    with running(tmp_path, login=False, rate_limit_per_window=2) as env:
        for sent in (env.auth, BAD_TOKEN, {}):
            results = [env.client.request(method, path, headers=sent) for _ in range(200)]
            assert {outcome(result) for result in results} == {(404, "signin_off")}
            assert {r.headers["cache-control"] for r in results} == {"no-store"}
        unreadable = env.client.request(
            method, path, content=b"{\xff", headers={"Content-Type": "application/json"}
        )
        assert outcome(unreadable) == (404, "signin_off")
        # none of the above counted against the token or the source
        assert env.client.get("/devices", headers=BAD_TOKEN).status_code == 401
        assert env.client.get("/devices", headers=env.auth).status_code == 200


def test_feature_off_leaves_neighbouring_paths_alone(tmp_path: Path) -> None:
    with running(tmp_path, login=False) as env:
        result = env.client.get("/session/unknown")
        assert outcome(result) == (404, "not_found")
        assert "cache-control" not in result.headers


BESIDE_THE_ROUTES = [
    ("PUT", "/session"),
    ("HEAD", "/session"),
    ("OPTIONS", "/session"),
    ("PATCH", "/session"),
    ("GET", "/session/"),
    ("DELETE", "/session/"),
    ("GET", "/session/activity"),
    ("PUT", "/session/activity"),
    ("POST", "/session/activity/"),
    ("GET", "/session/unknown"),
]


@pytest.mark.parametrize(("method", "path"), BESIDE_THE_ROUTES)
def test_feature_off_is_identical_to_an_unregistered_path(
    tmp_path: Path, method: str, path: str
) -> None:
    with running(tmp_path, login=False) as env:

        def ask(where: str):
            return env.client.request(method, where, follow_redirects=False)

        never = ask("/sessionx" + path.removeprefix("/session"))
        result = ask(path)
        assert (result.status_code, result.content) == (404, never.content)
        assert dict(result.headers) == dict(never.headers)  # also no no-store, no Location


def test_feature_off_has_no_collectors_route(tmp_path: Path) -> None:
    with running(tmp_path, login=False) as env:
        for sent in (env.auth, {}):
            assert outcome(env.client.get("/collectors", headers=sent)) == (404, "not_found")
