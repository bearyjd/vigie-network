# Web UI Sign-in, PR 2: Server Sign-in and Sessions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The API signs people in with the accounts file from PR 1 and lets a session do exactly what the web page does, with the feature off by default and the page unchanged.

**Architecture:** Four new modules in `server/src/vigie_api`: a pure session store, a pure sign-in service (limits, concurrency, replay), request checks for session calls, and the session routes. `app.py` changes only at its single authentication point (`check_auth`) and at startup.

**Tech Stack:** Python 3.12 standard library, FastAPI, pytest.

**Spec:** `docs/prp/005-web-ui-password-signin.md`

## Global Constraints

- No new runtime dependency. No database schema change.
- `VIGIE_UI_LOGIN_FILE` unset (or empty): every existing request behaves exactly as before. `api/openapi.yaml` stays byte-identical.
- A request with an `Authorization` header (even empty or not a bearer token) takes today's token path; the cookie is ignored.
- Cookie `__Host-vigie_session`: `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Max-Age`/`Expires`. Session id: `secrets.token_urlsafe(32)`; the server keeps only its SHA-256.
- Idle limit 1800 s. Absolute limit 43200 s. At most 5 sessions per account, that account's oldest dropped.
- Sign-in: 5 failures per source per 300 s, then 429 with `Retry-After`. At most 2 password checks at once, at most 1 per source, and at most 1 of the 2 held by sources with a recent failure. No global or per-account lockout.
- Request headers set by the page: `X-Vigie-UI: 1`, `X-Vigie-Session: <session key>`, `X-Vigie-Input: 1`.
- Audit principal `app:ui.<username>`; responses show `app`.
- Logs record the failure and the source address. Never a username, password, code, session id or session key.
- Tests use `ScryptParams(16384, 8, 1)` (pytest timeout is 20 s), placeholders only (`alice`, `bob`, RFC 5737 addresses), and `TestClient(app, base_url="https://testserver", client=(addr, port))` because a `Secure` cookie is not sent over http.
- Files stay under 800 lines (`app.py` is already 819: add as little there as possible). Functions under 50 lines.
- Conventional commits, no attribution line.

## Decisions made by this plan

1. Feature on and no `Authorization` header: the request is a session request, with or without a cookie. A missing, expired or unknown cookie gets the usual uniform 401 and counts against neither limiter (spec, "Guessing").
2. Session requests use the existing per-principal rate limit, keyed `ui.<username>`. `DELETE /session` is exempt so signing out always works.
3. Error codes: `signin_off` (404), `signin_failed` (401), `forbidden` (403, route not allowed), `request_rejected` (403, origin/header/content type), `session_changed` (403, key mismatch), `invalid_request` (422), `rate_limited` (429).
4. Session routes are `include_in_schema=False`: they are the page's private interface.
5. Feature on: uvicorn runs with `proxy_headers=False`, so no forwarded header can choose the source address. Feature off: unchanged (`True`).
6. Expiry uses the larger of wall-clock and monotonic elapsed time, so a clock step back or a suspended host cannot extend a session.
7. A session extends only when a request marked `X-Vigie-Input: 1` also carries the right session key. `GET /session` never extends.
8. A sign-in request carrying `Authorization` is refused with 403.

## Review Focus

1. A wrong-shaped or undecodable sign-in body must not count as a token failure or reach the password check (it must not pass through `_validation_error`'s authentication). Task 4.
2. A forged session write with an undecodable body is 403, never 422 or a stored decision. Task 3.
3. Non-ASCII bytes in `X-Vigie-Session` or the cookie are refused, never a 500. Tasks 1, 3.
4. `X-Forwarded-For` from a loopback client must not change the limited source when sign-in is on. Task 2.
5. An expired session is never revived by an input-marked request. Task 1.

---

### Task 1: Session store and sign-in service

**Files:**
- Create: `server/src/vigie_api/ui_sessions.py`, `server/src/vigie_api/ui_signin.py`
- Modify: `server/src/vigie_api/ratelimit.py` (add one method)
- Test: `server/tests/api/test_ui_sessions.py`, `server/tests/api/test_ui_signin.py`

**Interfaces:**
- Consumes: `ui_credentials.CredentialChecker.check(username, password, code, now) -> SignIn | None`, `ratelimit.FailureLimiter`, `ratelimit.source_key`.
- Produces:

```python
# ui_sessions.py
IDLE_S = 1800
ABSOLUTE_S = 43200
MAX_PER_USER = 5

@dataclass(frozen=True)
class Session:
    username: str
    key: str  # sent by the page with every change; repr=False

class SessionStore:
    def __init__(self, clock: Callable[[], float], monotonic: Callable[[], float] = time.monotonic) -> None
    def create(self, username: str) -> tuple[str, Session]   # (session id, session)
    def find(self, session_id: str) -> Session | None        # drops it if expired; never extends
    def touch(self, session_id: str) -> None                 # extends the idle limit of a live session only
    def end(self, session_id: str) -> None                   # unknown ids are ignored

# ui_signin.py
SIGNIN_FAILURES = 5
SIGNIN_WINDOW_S = 300
MAX_CHECKS = 2
BUSY_RETRY_S = 1

@dataclass(frozen=True)
class Blocked:
    retry_after: int

class SignInService:
    def __init__(self, checker: CredentialChecker, clock: Callable[[], float]) -> None
    def attempt(self, source: str, username: str, password: str, code: str) -> SignIn | Blocked | None

# ratelimit.py
class FailureLimiter:
    def has_failures(self, source: str) -> bool   # any failure still inside the window
```

All three methods of the store are thread-safe under one lock. Expired when elapsed since creation `>= ABSOLUTE_S` or since last touch `>= IDLE_S`, elapsed being `max(wall - wall0, mono - mono0)`. Ids and keys that are not ASCII simply match nothing.

`attempt` does admission, the check, the replay test, failure recording and release in one synchronous call, so a caller runs it in a worker thread and nothing can leak. Under one lock at admission: blocked source (`retry_after`) → `Blocked(wait)`; this source already in flight, or `MAX_CHECKS` in flight, or the source `has_failures` while another in-flight source also had failures → `Blocked(BUSY_RETRY_S)`; admission never waits. After `check` returns, under the lock: a `step <= last_step[username]` is refused, otherwise recorded. A refusal (`None`) is recorded in the limiter **before** the slot is released.

- [ ] **Step 1: Write the failing store tests**

Fake `clock` and `monotonic` as mutable one-element lists.

```python
def test_create_find_and_end():          # find(id).username == "alice"; len(key) >= 43; id != key; end(id) -> find is None; end("nope") is silent
def test_store_keeps_no_session_id():    # the id appears in no attribute of the store: id not in repr(vars(store))
def test_idle_limit():                   # t+1799 found; t+1800 None
def test_touch_extends_idle_only_to_the_absolute_limit():  # touch every 1000 s; found at t+43199, None at t+43200
def test_find_does_not_extend():         # find at t+1000 then t+1800 -> None
def test_touch_never_revives():          # t+1800: touch(id); find(id) is None, also after winding both clocks back
def test_wall_clock_set_back_still_expires():   # wall -= 3600, mono += 1800 -> None
def test_monotonic_stalled_wall_advances_expires():  # wall += 1800, mono unchanged -> None
def test_sixth_session_drops_the_oldest_of_that_user():  # 5 alice + 1 bob, 6th alice: first alice None, bob found
def test_expired_sessions_do_not_count_toward_the_limit()
def test_non_ascii_id_matches_nothing():  # find("é\udcff") is None, touch/end silent
```

- [ ] **Step 2: Write the failing service tests**

Real `CredentialChecker` with two accounts at `ScryptParams(16384, 8, 1)` for outcome tests; a stub checker whose `check` blocks on a `threading.Event` for concurrency tests. Sources `192.0.2.1`, `192.0.2.2`, `192.0.2.3`.

```python
def test_right_credentials_sign_in()                 # SignIn("alice", step)
def test_code_step_cannot_be_used_twice()            # same code again -> None; code of step-1 -> None; next step -> SignIn
def test_replay_state_is_per_account()               # bob may use the same step alice used
def test_replay_refusal_counts_as_failure()
def test_wrong_password_does_not_consume_the_step()  # then the right password with that code signs in
def test_five_failures_then_blocked_with_retry_after()  # 5 x None, 6th Blocked(300) with a frozen clock; other source still signs in; after +300 s allowed
def test_blocked_attempts_do_not_extend_the_block()
def test_success_does_not_clear_failures()           # 4 fail, 1 success, 1 fail, next Blocked
def test_one_check_per_source_at_a_time()            # second attempt from 192.0.2.1 -> Blocked(1), stub called once
def test_two_checks_at_most()                        # two clean sources in flight, third -> Blocked(1)
def test_second_slot_is_reserved_for_a_clean_source()  # .1 and .2 have a failure; .1 in flight -> .2 Blocked(1), clean .3 admitted
def test_ipv6_sources_group_by_64()                  # 2001:db8::1 in flight -> 2001:db8::2 Blocked(1)
def test_slot_released_when_the_check_raises()       # RuntimeError propagates; next attempt admitted; no failure recorded
def test_concurrent_burst_cannot_exceed_five_checks()  # 20 threads, one source, wrong password: stub call count <= 5
```

`has_failures`: false unknown, true after `record`, false after the window.

- [ ] **Step 3: Run both files, expect failure** — `cd server && uv run --frozen pytest tests/api/test_ui_sessions.py tests/api/test_ui_signin.py -q --no-cov` → import errors.
- [ ] **Step 4: Implement the two modules and `has_failures`.**
- [ ] **Step 5: Run again, expect pass**; `uv run --frozen ruff check . && uv run --frozen ruff format --check .`
- [ ] **Step 6: Commit** — `feat: add web UI session store and sign-in limits`

---

### Task 2: Turning it on

**Files:**
- Create: `server/src/vigie_api/ui_login.py`
- Modify: `server/src/vigie_api/config.py`, `server/src/vigie_api/app.py` (startup only), `server/src/vigie_api/cli.py:96-115`
- Test: `server/tests/api/test_ui_login_startup.py`

**Interfaces:**
- Consumes: Task 1; `ui_accounts.load_accounts`, `AccountsError`.
- Produces:

```python
# config.py
Settings.ui_login_file: Path | None = None        # env VIGIE_UI_LOGIN_FILE via _opt_path

# ui_login.py
@dataclass(frozen=True)
class UiLogin:
    signin: SignInService
    sessions: SessionStore

def load_login(path: Path, clock: Callable[[], float]) -> UiLogin   # AccountsError for every bad file
# app.py
app.state.ui_login: UiLogin | None
```

`load_login` turns a `ValueError` from `CredentialChecker` into `AccountsError`. `create_app` loads it **before** `open_overrides`. `_serve_main` catches `AccountsError` from `create_app` and returns `_refuse(f"sign-in accounts file: {exc}")`, and passes `proxy_headers=settings.ui_login_file is None` to `uvicorn.run`.

- [ ] **Step 1: Write the failing tests**

```python
def test_unset_and_empty_variable_mean_off()      # from_env({}) and {"VIGIE_UI_LOGIN_FILE": ""} -> None
def test_variable_names_the_file()
def test_app_without_the_file_has_no_login()      # app.state.ui_login is None
def test_app_with_a_good_file_has_login()
@pytest.mark.parametrize  # missing, directory, mode 0000 (skip if root), header only, empty file,
                          # garbage line, duplicate username
def test_bad_file_refuses_to_start(case)          # create_app raises AccountsError; message holds no salt, hash or secret hex/base32; overrides.db was not created
def test_serve_refuses_with_a_reason(capsys)      # main([...,"--insecure-dev"]) == 2; "refusing to start: sign-in accounts file:" in stderr; uvicorn.run (monkeypatched) not called
def test_serve_disables_proxy_headers_only_when_on()   # captured kwargs: False with the file, True without
def test_forwarded_header_cannot_change_the_source()   # uvicorn.Config(app, proxy_headers=False).load(); the loaded app keeps scope["client"] == ("127.0.0.1", 1) given X-Forwarded-For
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the new file plus `tests/api/test_api_cli_openapi.py`, expect pass; ruff.**
- [ ] **Step 5: Commit** — `feat: load web UI sign-in accounts at API startup`

---

### Task 3: What a session may do

**Files:**
- Create: `server/src/vigie_api/ui_access.py`
- Modify: `server/src/vigie_api/app.py` (`check_auth` only)
- Test: `server/tests/api/test_ui_access.py`, `server/tests/api/ui_login_helpers.py`

**Interfaces:**
- Consumes: `UiLogin`, `Session`, `tokens.Principal`, `ApiError`.
- Produces:

```python
# ui_access.py
COOKIE = "__Host-vigie_session"
UI_HEADER, SESSION_HEADER, INPUT_HEADER = "x-vigie-ui", "x-vigie-session", "x-vigie-input"
ALLOWED: frozenset[tuple[str, str]]     # (method, route path template)

def check_origin(request: Request) -> None       # 403 request_rejected unless Origin == f"{scheme}://{Host}" (case-insensitive), X-Vigie-UI == "1",
                                                 # and, when a body is declared, media type application/json (parameters allowed)
def authorize(request: Request, login: UiLogin) -> tuple[tokens.Principal, Session] | None
                                                 # None: no live session. ApiError 403 otherwise refused.
```

`ALLOWED` is exactly:
`GET` `/coverage`, `/probes`, `/devices`, `/devices/{device_id}`, `/devices/{device_id}/activity`, `/incidents`, `/incidents/{incident_id}`, `/events`, `/collectors`, `/session`;
`POST` `/incidents/{incident_id}/snooze`, `/incidents/{incident_id}/{action}`, `/session/activity`;
`DELETE` `/session`.

Order inside `authorize`: cookie → `sessions.find` (None → return None) → `(request.method, request.scope["route"].path)` in `ALLOWED` else `forbidden` → for any method other than GET/HEAD: `check_origin`, then the session key (`hmac.compare_digest` on UTF-8 bytes, `surrogateescape`) else `session_changed` → if `X-Vigie-Input: 1`, the key matches and this is not `GET /session`: `sessions.touch`. Principal: `tokens.Principal(token_id=f"ui.{username}", scope=tokens.SCOPE_APP)`.

In `check_auth`: when `app.state.ui_login` is set and `"authorization" not in request.headers`, call `authorize`; `None` → `_unauthorized()` with no limiter call and no database open; otherwise apply `token_limit.allow(principal.token_id)` except for `DELETE /session`, set `request.state.session` and `request.state.authenticated = True`, return the principal. Everything else in `check_auth` is unchanged.

- [ ] **Step 1: Write the failing tests**

`ui_login_helpers.py` holds an `env` variant whose `Settings.ui_login_file` names a file with `alice` and `bob`, a client with `base_url="https://testserver"`, `sign_in_directly(env, "alice") -> (headers, session)` using `app.state.ui_login.sessions.create` and setting the cookie, and one open monitoring incident (reuse the setup in `tests/api/incident_helpers.py`).

```python
def test_session_reads_each_page_route()          # every GET in ALLOWED except /collectors and /session answers 200
def test_every_other_route_refuses_a_session()    # walk app.routes: each APIRoute (method, path) not in ALLOWED and not /healthz, /, /ui, sign-in
                                                  # answers 403 "forbidden" to a session with valid write headers; assert the walk visited
                                                  # PATCH /devices/{device_id}, POST .../evidence-pack, PUT .../essential and GET /suggestions;
                                                  # overrides.db audit_log is unchanged
def test_allow_list_names_real_routes()           # the incident entries match registered (method, path) pairs
def test_decision_is_stored_under_the_user_and_shown_as_app()   # all four actions; audit_log.principal == "app:ui.alice"; response and GET decided_by == "app"
def test_two_users_do_not_share_receipts()        # same X-Request-ID from alice then bob -> second is not a replay
@pytest.mark.parametrize  # no Origin, "null", "http://testserver", "https://testserver:8443", "https://other.example",
                          # no X-Vigie-UI, X-Vigie-UI "0", text/plain body, form body
def test_forged_write_is_rejected(case)           # 403 request_rejected; nothing written
def test_forged_write_with_undecodable_body_is_403()            # bytes b"{\xff"
def test_wrong_or_missing_session_key_is_session_changed()      # incl. bob's key with alice's cookie, and header bytes b"\xff"
def test_reads_need_no_key_or_origin()
def test_missing_unknown_expired_cookie_is_uniform_401_and_never_blocks()  # 200 requests; then a bad token from the same source still gets 401 not 429
def test_session_works_while_its_source_is_blocked_by_token_failures()
def test_authorization_header_wins_over_cookie()  # "", "Basic x", bad bearer -> 401 and counted; good read-only bearer + session cookie POST decision -> 403
def test_token_requests_unchanged_with_feature_on()
def test_feature_off_ignores_the_cookie()         # 401, and repeated requests reach 429 as today
def test_input_header_with_key_extends()          # clock +1000 input read, +1000 read still 200
@pytest.mark.parametrize  # no input header; input header without key; wrong key
def test_background_reads_do_not_extend(case)     # +1000 then +900 -> 401
def test_session_rate_limit_is_per_user()         # Settings(rate_limit_per_window=2): alice 429 on third, bob 200
def test_non_ascii_cookie_is_401()
```

The `env` clock must be mutable (`clock=lambda: now[0]`).

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.** `request.scope["route"]` is the matched `APIRoute`; a request with no route never reaches `check_auth`.
- [ ] **Step 4: Run the new file and all of `tests/api`, expect pass; ruff.**
- [ ] **Step 5: Commit** — `feat: let a web UI session do what the page does`

---

### Task 4: Sign-in, session and collector routes

**Files:**
- Create: `server/src/vigie_api/ui_routes.py`
- Modify: `server/src/vigie_api/app.py` (one `ui_routes.install(...)` call), `server/src/vigie_api/monitoring.py` (add `reporting_collectors`)
- Test: `server/tests/api/test_ui_routes.py`

**Interfaces:**
- Consumes: Tasks 1-3.
- Produces (what PR 3's page calls):

| Route | Success | Notes |
|---|---|---|
| `POST /session` body `{"username","password","code"}` | `data {"username","session_key"}` + cookie | `check_origin`; no key |
| `GET /session` | `data {"username","session_key"}` | never extends |
| `DELETE /session` | `data null` + cookie cleared | ends it server-side |
| `POST /session/activity` | `data null` | extends only with the input header |
| `GET /collectors` | `data [{"collector_id"}]` | feature on only; sessions only |

```python
SIGNIN_BODY_BYTES = 8192
def install(app, login: UiLogin | None, authenticate, get_inv) -> None
def reporting_collectors(inv) -> list[str]     # revoked=0 AND last_seq>0, ORDER BY id, LIMIT 100
```

Feature off: the four `/session` routes answer 404 `signin_off` without authenticating, and `/collectors` is not registered. Feature on: the session routes other than sign-in depend on `authenticate` and then require `request.state.session`, else 403 `forbidden` (so a token cannot use them). All `/session` responses carry `Cache-Control: no-store`.

`POST /session` is an `async def` that takes only `Request` and `Response` (no body model, so FastAPI's validation handler never runs). Order: `check_origin` → refuse an `Authorization` header (403 `forbidden`) → read the body with `request.stream()`, stopping with 413 `payload_too_large` past `SIGNIN_BODY_BYTES` → `json.loads` (catch `ValueError`, `RecursionError`) must give a dict with exactly the three keys, all `str`, else 422 `invalid_request` with a fixed message → `await run_in_threadpool(login.signin.attempt, source, ...)` → `Blocked` → 429 + `Retry-After`; `None` → log `sign-in failed from <source>` and 401 `signin_failed` ("wrong username, password or code"); success → end the session named by the cookie sent, create, set the cookie.

- [ ] **Step 1: Write the failing tests**

```python
def test_sign_in_sets_the_cookie()          # Set-Cookie starts "__Host-vigie_session=", has Secure, HttpOnly, SameSite=strict, Path=/, no Max-Age/expires/Domain; session_key in data; session id not in body
def test_signed_in_client_reads_and_decides()      # end to end through the routes only
@pytest.mark.parametrize  # wrong user, wrong password, wrong code, malformed code, replayed code, 5000-char password
def test_every_refusal_looks_the_same(case)        # identical status and body; no cookie
def test_failure_log_has_source_and_nothing_secret(caplog)     # username, password, code absent from all records; same after success
def test_sixth_attempt_is_429_with_retry_after()   # and a second client address still signs in
@pytest.mark.parametrize  # b"", b"[]", b"null", b"{", b"\xff", b"["*8000, missing key, extra key, number code, null password
def test_bad_shape_is_422_and_not_counted(case)    # checker never called (spy); then 5 wrong passwords are still 401, and a bad bearer token is 401 not 429
def test_oversized_body_is_413()                   # 9000 bytes declared, and chunked without length
def test_forged_sign_in_is_rejected()              # no Origin / no header / text/plain -> 403, checker never called
def test_sign_in_with_authorization_is_403()
def test_sign_in_ends_the_previous_session()       # bob signs in over alice's cookie: alice's old id -> 401
def test_failed_sign_in_keeps_the_previous_session()
def test_status_returns_name_and_key_and_does_not_extend()     # +1700 GET with input header and key, +200 -> 401
def test_sign_out_ends_it_server_side()            # replaying the old cookie -> 401; Set-Cookie Max-Age=0
def test_sign_out_needs_key_and_origin()
def test_sign_out_works_when_rate_limited()
def test_activity_extends()
def test_token_cannot_use_session_routes()         # GET/DELETE /session, activity, /collectors -> 403 with valid app token
def test_collectors_lists_reporting_unrevoked()    # three rows: reported, revoked, never reported -> only the first
def test_collectors_503_without_inventory()
@pytest.mark.parametrize  # POST/GET/DELETE /session, POST /session/activity
def test_feature_off_says_signin_off(case)         # 404 signin_off; 200 repeats never rate limit a token
def test_feature_off_has_no_collectors_route()     # 404 not_found
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run all of `tests/api`, expect pass; ruff.**
- [ ] **Step 5: Commit** — `feat: add web UI sign-in, session and collector routes`

---

### Task 5: Documentation and gates

**Files:**
- Modify: `docs/api.md` (a "Web page sign-in" section), `docs/prp/005-web-ui-password-signin.md` (status line only: PR 1 merged, PR 2 adds server sign-in, page and deployment not built)

**Interfaces:** documents Task 4's table, the headers, error codes, limits, the allow list, and that the page does not use any of it yet and there is no supported deployment setting until PR 3.

- [ ] **Step 1: Write the section.** Placeholders only.
- [ ] **Step 2: Gates** — `scripts/ci.sh server deploy contracts` exit 0; `git diff --exit-code origin/main -- api/openapi.yaml`; `python3 tools/docs_private_info_lint.py`; `python3 deploy/tests/check_refs.py --release` (both exit 0; use each tool's documented arguments if they differ).
- [ ] **Step 3: Commit** — `docs: describe web UI sign-in on the server`

## Carried to PR 3 (record in the PR body)

- The page must send its sign-in, sign-out, activity and decision requests with `referrerPolicy: 'same-origin'`: with today's `'no-referrer'` and `mode: 'same-origin'`, browsers send `Origin: null`, which this server refuses.
- Reads need `credentials: 'same-origin'` (today `'omit'`).
- Deployment settings, network mode for real source addresses, docs for running `ui-users`.
- Still open from PR 1: run `ui-users` in the production image before any deployment; confirm Bitwarden accepts the `otpauth://` address before PR 3 merges.
