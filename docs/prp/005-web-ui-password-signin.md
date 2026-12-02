# PRP 005: web UI sign-in with accounts and a second factor

Status: approved by the owner on 2026-11-30. PR 1 (accounts and command) and PR 2 (server
sign-in and sessions) are built; the page and the deployment settings are not.

Lines marked **(proposed)** were the author's calls, approved with the document. The rest the owner asked
for or chose.

## Intent

Today the web page asks for a read-only token, then a second token to record a decision, and that
editing mode ends after 5 minutes. Both are long random strings, the token fields disable autofill,
and a reload starts over. For a home network this is too much work. The owner wants people to open
the page, sign in with a username and password, and get on with it, with several users, a way to
recover from a forgotten password, and a second factor.

## Goals

- A username, password and authenticator code sign-in on the web page covers viewing and recording
  incident decisions.
- Several users, managed by the owner with a command.
- Recovery: the owner can reset a forgotten password or a lost authenticator.
- Automatic sign-out after a period of inactivity.
- A password manager can save and fill the sign-in form, and Bitwarden can hold the code secret.
- Programs that call the API keep using bearer tokens, with unchanged behaviour.
- An install that does not turn the feature on behaves exactly as before.

## Non-goals

- Roles: every user can do the same things.
- Self-service in the web page: changing a password, enrolling or recovering an account.
- Recovery codes, recovery by email, passkeys, push or SMS codes.
- Staying signed in across a restart of the API service.
- Any database schema change or new runtime dependency.
- Any change to collector or ingest authentication.
- Giving the web page new things it can change. It records incident decisions and nothing else.

## Anti-goals

The feature has failed, even if sign-in works, if any of these is true:

- Token checks became weaker, or a request carrying a token gained or lost a privilege.
- Another web page can make a signed-in browser change anything.
- A password is stored recoverably, or a password, authenticator secret or code appears in a command
  line argument, environment variable or log.
- The second factor can be skipped on any path that creates a session.
- A change to one account silently changes or removes another.
- The page stays signed in forever because it refreshes itself.
- Wrong guesses from one device lock a user out from another.

## Constraints

- The API runs as one process, over TLS (a self-signed certificate is normal), in a container with a
  read-only root filesystem, 512 MiB of memory and one CPU. Secrets arrive as mounted files.
- The repository is public: examples use placeholders.
- The page keeps nothing in `localStorage`, `sessionStorage` or IndexedDB, and keeps its current
  content security policy.
- A decision's `decided_by` in API responses stays `app`; the page rejects any other value.
- This work does not change where the API listens. The renderer publishes it on the loopback address;
  an install may publish it on a LAN address by hand.
- Rootless container networking can rewrite the source address, so that every remote browser reaches
  the API from the same address. This has been observed on the pilot.

## Approaches

| Approach | Trade-off | Result |
|---|---|---|
| 1. Accounts in a mounted secret file managed by command, sessions in API memory | No database change and a simple rollback. A restart signs everyone out; any account change needs one; no self-service | **Chosen by the owner**, also after adding several users |
| 2. Accounts and sessions in `overrides.db`, self-service in the page | Live changes and recovery codes, but a schema upgrade that older builds refuse, backup tool changes, account screens and roles | Not chosen |
| Sign-in page on a reverse proxy | The proxy would hold an edit token and is one more part to run | Ruled out |
| Make the token fields work with password managers | Still two secrets and a 5-minute limit | Ruled out: not a single sign-in |

## How it works

### Turning it on **(proposed)**

`VIGIE_UI_LOGIN_FILE` names the accounts file. Unset: the feature is off, the sign-in routes answer
that sign-in is off, and the page shows today's token form. Set but missing, unreadable, malformed,
empty or holding a duplicate username: the API refuses to start and says why, without printing file
contents.

### Accounts file and command **(proposed)**

- One versioned text file, one account per line: username, hashing parameters, random salt, password
  hash and authenticator secret. At most 10 accounts.
- `vigie-api ui-users` has `add`, `set-password`, `new-code`, `remove` and `list`, each working on a
  file path the owner gives. It asks for passwords twice on a terminal and takes no password or secret
  as an argument or environment variable. It opens no database. It writes the whole new file
  atomically with mode 0600, keeping every other account's line byte for byte. `list` prints
  usernames only.
- The owner keeps that file on the server, private, replaces the container secret from it and
  restarts the API. Nothing takes effect before the restart.
- Passwords are hashed with `scrypt` from the Python standard library. One set of parameters per
  file, bounded on read, chosen so one check costs roughly 0.1 to 0.5 s on the target host, so that
  every check, including one for an unknown username, costs the same. Changing the parameters means
  resetting every password.
- `remove` refuses to remove the last account; turn the feature off instead.
- The command displays secrets, so the documented way to run it keeps its terminal output out of the
  journal and container logs.
- Minimum password length 12. Maximum length bounded. Username: 1 to 32 of `a-z 0-9 _ -`.

### Second factor **(proposed)**

- Required for every account. Time-based codes (RFC 6238, SHA-1, 6 digits, 30 s), which common
  authenticator apps and password managers support. No new dependency.
- `add` and `new-code` create a random 160-bit secret and show it once on the terminal, as text and as
  an `otpauth://` address for manual entry. No QR image. The command writes the account only after the
  owner types a correct code, which proves the app is set up.
- The server accepts the current step and one step either side, and refuses a step already used by
  that account since the API started.
- Sign-in takes username, password and code in one request. Any wrong part gives the same message and
  does the same work. A code is never checked in a way that reveals whether the password was right.
- Codes depend on the server clock. If it is wrong by more than about half a minute, sign-in fails;
  token access is unaffected.

### Recovery

There is no recovery in the page. The owner, who has shell access to the server, resets the account
with `set-password` (forgotten password) or `new-code` (lost authenticator), then restarts the API,
which ends every session. The same restart is how a removed account loses access.

### Sessions **(proposed)**

- Sign-in creates a random 256-bit session id. The server keeps only its hash, in memory.
- Cookie: `__Host-vigie_session`, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no lifetime
  attribute, so closing the browser discards it.
- Inactivity limit 30 minutes. Absolute limit 12 hours. Both enforced by the server.
- The page refreshes itself, so a request extends the inactivity limit only when the page marks it as
  following real input (pointer, keyboard, touch or scroll). Background refreshes do not extend it.
  When there has been input and nothing else is being sent, the page reports it, at most once a
  minute, so reading or filling in a form counts.
- The page also times inactivity itself: with no input for 30 minutes it signs out and clears what it
  shows, even if it was sending nothing. Checking whether a session is alive does not extend it.
- Automatic refresh pauses while a decision form is in use, not merely because the user may edit.
- Signing in ends the session whose cookie the browser sent. Each session has a second random value,
  given to its own page, which that page sends with every change. If it does not match the cookie's
  session, for example because someone else signed in from another tab, the change is refused and the
  page clears and reloads its state. A decision is never recorded under another user's name.
- A session belongs to one account. At most 5 per account; that account's oldest is dropped, so one
  user cannot push another out. Sign-out ends the session on the server.
- Reloading the page keeps you signed in. Switching tabs does too. The page shows who is signed in.

### What a session may do **(proposed)**

An allow list of exactly what the page does: the reads it calls (coverage, probes, devices, activity,
incidents, events), the collector list, its own session status and sign-out, and the incident decision
routes (`acknowledge`, `snooze`, `mark-expected`, `clear`). Every other route, read or write, answers
403 to a session. The server enforces this; it does not rely on the page.

If a request carries an `Authorization` header, only the token counts and the cookie is ignored.

The audit record names `app:ui.<username>` **(proposed)**. API responses show it as `app`, in this
build and in older ones after a rollback, because both already mask names that start with `app:`. A
token id cannot contain a dot, so the name cannot collide with a token.

### Protection against forged requests **(proposed)**

For sign-in, sign-out and any change made with a session cookie, the server requires all of: an
`Origin` equal to the page's own scheme, host and port; `Content-Type: application/json` where there
is a body; and a custom request header the page sets. No cross-origin sharing is enabled.
`SameSite=Strict` alone is not enough, because another service on the same host name counts as the
same site.

### Guessing **(proposed)**

- A limit on failed sign-ins per source address, separate from the token failure limit: 5 failures in
  5 minutes, then 429 with `Retry-After`. No global lockout.
- The limit needs real source addresses. Where rootless networking rewrites them, the API unit is
  changed to preserve them (chosen by the owner over a design that never blocks and only slows down).
  See Deployment.
- At most 2 password checks run at once, so a flood cannot exhaust memory or CPU, and at most 1 per
  source. One of the two is reserved for sources with no recent failure. Extra attempts get 429.
- Sources are grouped as the token failure limiter groups them (IPv6 by /64).
- A missing, expired or unknown session cookie counts against neither limit, so tabs left open across
  a restart lock nobody out. A valid session works even while its source is blocked.
- A wrong username, password or code takes the same work and returns the same message. Failures of
  any part count against the same limit. There is no per-account lockout.
- Logs record the failure and source address, never the username typed, the password or the code.

### The page

- Feature on: a form with username, password and code (`autocomplete="username"`,
  `"current-password"` and `"one-time-code"`), replacing the token form. A **Sign out** button.
- Incident review controls appear directly. The writer token box and the 5-minute limit are gone.
- When the server says the session ended, the page clears what it showed and returns to the form,
  with a message saying it signed you out.
- A decision still sends the version it read, so a stale edit still reports a conflict.
- Feature off: no visible change.
- **(proposed, new)** After sign-in the page finds the collector for you. With one collector it is
  selected; with several you pick from a list. This needs one small read-only route that lists
  collector ids. Without it, the sign-in screen would still ask for a collector id. The route exists
  only with the feature on, answers sessions only (tokens gain nothing), and lists collectors that
  have reported and are not revoked.

### Deployment and rollback

- The renderer and compose files gain an opt-in setting that mounts the secret into the API only, sets
  the variable, and selects a rootless network mode for the API service that keeps source addresses.
  Output is byte-identical when it is off.
- Turning it on is not complete until the API log shows a remote browser's own address. If it still
  shows a gateway address, the docs say that the failure limit then applies to everyone together, so
  any device that can reach the API can block sign-in, and tell the owner to fix it or turn it off.
- Docs cover a first setup, adding and removing users, both resets, and hand-edited units (add the
  secret, variable and network lines, reload, restart the API).
- Rollback: remove those lines and restart, or run the previous image. Token sign-in returns. There
  is nothing to migrate back. The network line can stay or go on its own.

## Delivery **(proposed)**

Three pull requests, in order: (1) the accounts file, code checking and the command; (2) server
sign-in, sessions and what a session may do, with the feature off by default and the page unchanged;
(3) the page and deployment docs. Each is written test-first and gets an independent security review
and a second review before merge. Code checking is tested against the RFC 6238 test values. Bitwarden filling
is tried on the self-signed certificate. Browser
checks cover sign-in, each kind of failure, sign-out, inactivity, reload, a stale edit and the
feature-off page. Source addresses are checked on the target host. Deployment is a separate decision.

## Left to the builder

Module layout, route paths and response shapes, header names, exact messages, the file's field
encoding, command flags, how the command is run on the server, `scrypt` parameters within the limits
above, and test structure. Verify on the target Podman version how a secret is
replaced, and which network setting keeps source addresses while publishing both the loopback and any
LAN address.

## Accepted limits

- Any other service on the same host name receives the session cookie, since cookies ignore ports.
  Run Vigie on a host name that serves nothing untrusted.
- With a self-signed certificate, the browser warning remains. Some password managers will not fill
  a page with a certificate error.
- Someone using an unlocked, signed-in browser can record incident decisions until it signs out.
- **Every user sees everything**, including other people's devices and their network activity.
- Whoever can read the accounts file or the server's secret store can generate valid codes and can
  try to guess passwords offline. Protect it and any backup of it.
- After a restart, a code used just before it can be used once more while it is still current.
- The page shows decisions as made by `app`; only the audit record says which user.
