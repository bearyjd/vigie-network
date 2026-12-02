# Human identity decisions

The API is the sole writer of human intent in `overrides.db`. It opens `inventory.db`
read-only. The pipeline opens `overrides.db` read-only and writes derived inventory state.
These ownership boundaries also apply to accepting suggestions and clearing vetoes.

All data endpoints use the existing response envelope and bearer authentication; `/healthz`,
`/ui/` and the `/` and `/ui` redirects are public. The generated
[`api/openapi.yaml`](../api/openapi.yaml) describes request bodies and error responses.
No generated TypeScript client exists in `api/`.

The read-only GUI is served at `/ui/`; `GET`/`HEAD` on `/` and `/ui` answer `307` with the
relative `Location: /ui/` (no query or proxy headers are consulted).

| Method | Endpoint | Human action |
|---|---|---|
| POST | `/suggestions/{suggestion_id}/accept` | Apply a label/group decision or confirm a merge; `remember: true` also approves a rule |
| POST | `/suggestions/{suggestion_id}/reject` | Reject a suggestion |
| POST | `/identity/merges/{merge_id}/undo` | Revoke a confirmed merge |
| GET | `/identity/rules` | Page through rules, including expiration/revocation and active state |
| POST | `/identity/rules` | Approve a standing rule |
| DELETE | `/identity/rules/{rule_id}` | Revoke a standing rule |
| POST | `/identity/candidates/{candidate_id}/clear-veto` | Request one veto clearance |

Write bodies carry `expected_versions: {"device-id": 3, ...}` for exactly the involved devices.
For a single device, `expected_version: 3` is also accepted. Supply exactly one form. Versions
come from `GET /devices/{id}` detail's `identity_override_version`, keyed by its `requested_id`;
a device with no own override has version 0. This also exposes an alias's own version for merge
undo. The effective `override_version` and ETag continue to describe the canonical device and
are used for PATCH. Rule creation also requires `device_id` and `signature`, and accepts
`expires_at`. For example:

```json
{
  "device_id": "device-id",
  "expected_version": 0,
  "signature": {"opt55": "1,3,6", "opt60": "vendor", "hostname": "phone"}
}
```

Optional `X-Request-ID` is bounded plain ASCII. Reusing it for the same action, target, principal,
and body returns the recorded result; changing the body returns 409. Without a request id, the
body identifies retries. Accepted/rejected suggestions and completed undo operations also remain
idempotent across new request ids. Use the returned new device versions for a later action.

## Rules and human approval

Rule creation and revocation require the control app's explicit `rules:write` privilege.
Integration/service and read-only tokens cannot approve rules. The principal recorded in
`created_by` and the audit log remains `app:<token_id>`. The control app is responsible for
obtaining human approval: person identities and owner decision D6 remain unresolved.
Issue that control-app token with `python -m vigie_api tokens create --rules-write`.

A signature requires opt55 and opt60 and at least one hostname or mDNS name. Every supplied
field is validated; a malformed optional field rejects the whole rule. Names use the pipeline's
Unicode `fold()` before storage, and validation shares the pipeline rule parser. Rule expiration
uses `expires_at`, defaulting to 180 days; revocation records a timestamp and retains history.

`GET /identity/rules` uses keyset pagination ordered by `(created_at, id)`. `limit` defaults
to 50 and accepts 1–200; pass the opaque `page.next_cursor` back as `cursor`. A null cursor
means the history is exhausted. Revoked and expired rules remain in this paged history.
Malformed cursors return an enveloped 400; invalid limits return an enveloped 422.

Rules may be created for any group. Automatic rule attachment still requires the target to have
an explicit group whose `auto_inherit` is 1. In other groups the pipeline requests confirmation;
creating a rule does not bypass that gate. Revoking or expiring a rule does not detach a MAC
that was already attached.
After a merge, revoking an older rule uses the canonical target's current override version.
Retiring its target does not prevent revocation.

## Suggestions, merges, and undo

Acceptance checks both the caller's device versions and the suggestion's stored basis under
one overrides write transaction. Expired suggestions, retired/orphaned devices, aliases, and
merge candidates outside `open`/`suggested` cannot be accepted. Merge acceptance checks current
inventory activity and components in read transactions before acquiring the overrides writer
lock, then revalidates the exact links and device versions with indexed lookups under the lock.
Oversized components, observation/activity inputs, or alias flattening return 409
(`merge_too_large`, requiring an operator) before any mutation.
The defaults in API `config.py` are 256 combined component IDs (`MAX_MERGE_ALIASES`),
1024 observations (`MAX_MERGE_OBSERVATIONS`), 8192 activity rows
(`MAX_MERGE_ACTIVITY_ROWS`), and 256 link writes (`MAX_MERGE_FLATTEN_WRITES`).
Operators can set the corresponding `VIGIE_API_MAX_MERGE_*` environment variables.
Activity overlap is checked in both component directions, so a short interval fully contained
in its peer's activity cannot pass by choosing the merge direction. Canonical write lookups use
at most 33 primary-key link reads; cycles and chains beyond 32 links return 409 without mutation.

Merge acceptance records one identity link, merge history, the suggestion decision, version
increments, and an audit entry together. Repeating an accepted request returns its recorded
result without another decision or link. Rejection records a decision without changing device
classification or trust. Undo revokes the link and retains history; repeating an undo is a no-op.
Device versions protect undo against intervening human changes.
Remembered-rule approval includes the complete inserted rule in the same transaction's audit
entry, including signature, expiry, target group, and creator.
Undo also revokes a rule created by that merge's `remember: true` approval, so it requires
`rules:write` when it revokes that rule. Independently created rules remain separate approvals.

## Clearing a veto

Clearing records an audited `candidate_decisions` intent in `overrides.db`, keyed by candidate
id and its exact ordered device pair. It never updates inventory from the API. The next pipeline
pass consumes that intent once, marks the matching veto `cleared` in inventory, and performs
a fresh compute/apply cycle. A clearance alone never attaches a MAC, and current overlap still
blocks attachment and establishes a fresh sticky veto. That veto survives evidence retention;
another audited clearance is required. A consumed clearance cannot clear any later veto again.
An ordinary dismissed suggestion keeps its existing sticky semantics.

Sticky vetoes can name historical merged aliases. To clear one, `expected_versions` must cover
the union of its exact two endpoints and their current canonical devices (at most four distinct
IDs). Fetch `GET /devices/{id}` for each endpoint, follow `merged_into` when present, and read
each requested ID's `identity_override_version`. Canonical versions cannot replace an alias's
own version. Missing or retired canonical devices, missing historical endpoints, cycles and
overlong link chains fail closed. A retired historical alias is allowed when its canonical
device remains live. The intent retains the original ordered candidate pair; all supplied
device versions advance in the same audited transaction and return in `data.versions`.
The pipeline still checks current rules, groups, identity state and overlap before attachment.

## Write costs and safety

Each successful human mutation and its audit entry commit together. New writes use optimistic
device versions; stale versions return 409 without a write. Idempotent retries do not create
new audit rows. Request ids correlate audit entries without including bearer credentials.
The existing body-size cap and per-token rate limiter apply to every new write endpoint.

Reads, token verification, failed requests, and idempotent retries do not stamp tokens or update
counters in SQLite. `identity_version.version` advances in the same transaction as
attach-relevant changes: rules, links, candidate/clear-veto decisions, suggestion decisions,
device group changes, and group `auto_inherit` changes. The pipeline reads it in its snapshot
and compares it immediately before each attach. It also checks the schema version to fail
closed on concurrent schema changes. A relevant write drops remaining attaches for
that pass; the next pass recomputes. Repeated relevant writes can keep delaying attachment.
Token lifecycle, audit/receipt/history-only writes, and device `name`, `owner`, `type`, version
and update metadata alone are irrelevant to attach authorization and do not delay attaches.
Inventory `identity_state` is checked separately under the pipeline lock; the API exposes no
override for it. Old overrides schemas without the version table retain the conservative
`PRAGMA data_version` fallback, where any commit delays the pass's remaining attaches.

The write-path policy test enumerates every SQL mutation in `vigie_api/*writes*.py`.
Its explicit irrelevant-table allowlist is `audit_log` (audit history), `api_write_receipts`
(retry receipts), and `identity_merges` (undo history; live authorization resides in links,
rules, and decisions). Label-only `device_overrides` writes are excluded by column-sensitive
triggers. Token writes in `tokens.py` are also irrelevant. Changes to this policy require an
explicit classification in the test; table triggers ensure relevant bumps share the mutation's
transaction, including direct group and `auto_inherit` edits.

## Accepted residual risk

- **Cross-database acceptance race.** Inventory and overrides are separate databases. The API's
  read-only inventory mounts cannot take a cross-process lock spanning inventory checks and
  the overrides commit. A merge acceptance can therefore rest on inventory checks that the
  pipeline has since made stale. The pipeline revalidates on its next pass and flags conflicts;
  acceptance does not provide a cross-database atomic snapshot through commit.
- **Attach availability.** Relevant writes delay attaches by one pass; irrelevant writes do
  not. Sustained relevant changes can keep invalidating plans despite per-token rate limits.


## Last observed address

Device list and detail responses include nullable `last_observed_ip` and
`last_observed_ip_at`. They report the latest valid source-address association
from DHCP lease or neighbour evidence for the identity's MACs, including its
currently merged members. `last_observed_ip_at` is the collector batch window
end of the snapshot that most recently *reported* the pairing. The collector
sends lease and neighbour changes as deltas, so it is not "last seen at this
address", lease expiry, packet arrival time, or server receipt time. This
historical observation does not guarantee the device's current address. An
address never creates an identity link or changes a human label.

IPv4 and IPv6 are supported. IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are
normalised to IPv4 before filtering and storage. Excluded classes: unparseable
or scoped (`%zone`) spellings, unspecified (`0.0.0.0`, `::`), the IPv4 `0.0.0.0/8`
block, multicast, loopback, link-local (`169.254.0.0/16`, `fe80::/10`), and
the IPv4 reserved `240.0.0.0/4` block, which includes limited broadcast
`255.255.255.255`. Observations stamped more than 300 s after the batch was
received (collector clock skew) are excluded. Older stamps are accepted for
any spool age the ingest endpoint accepts, because the upsert is monotonic: a
late batch can never replace a newer observation. The newest sensor
stamp wins; equal stamps prefer lease evidence, then the lexically greatest
canonical address (and MAC for an otherwise equal identity-level tie). This is a
deterministic presentation choice, not proof of address ownership.

Caveats. The same address can be reported for several MACs after a DHCP
reassignment or a duplicate address; the previous holder keeps showing it until
newer evidence for that MAC arrives. A collector whose clock runs up to 300 s
fast can out-stamp a correct collector's newer pairing. Neither case is
resolved by the server.

Visibility. Every valid token scope (app, service, integration, read-only)
that can read `/devices` sees these fields; there is no per-field gating. No
IP addresses were exposed by the API before this field was added. Treat any
token that can read devices as allowed to see local and global addresses.

Incremental sync. `updated_at` and `updated_since` do not move when only a
merged member MAC's address changes (they follow the canonical device's own row
and overrides). Clients that need address changes should refresh the pages they
display rather than rely on `updated_since` alone.

Pipeline schema 10 retains one latest association per observed MAC. It does not
replay processed batches or backfill old raw data. Fields remain null until new
qualifying lease/neighbour evidence arrives; an API reading an older pipeline
schema also returns null. Merge and undo recompute the view from current member
MACs. Device filtering and pagination are unchanged, with one indexed address
query scoped to each returned page. Existing clients can ignore the additive
fields; terminal viewers should use `.get` for compatibility with older APIs.

## Activity and baseline status

`GET /devices/{device_id}/activity?collector_id=` includes the upload reference in `baseline`.
When the engine has a DNS profile for that collector and identity, `data.dns_baseline` contains
its state, reference ID, algorithm, config version, training counts and times, and the
`median_queries` per qualified UTC hour. The median is null until a mature reference is usable.
Older inventories and collector/identity pairs without a DNS profile omit `dns_baseline`.
Malformed stored algorithm or digest values are null.

## Incidents and review lifecycle

Monitoring incidents (`GET /incidents`, `GET /incidents/{id}?collector_id=`) carry two independent axes.
The pipeline alone owns `state` (`open`, `resolved`, `superseded`). Humans own `review`, an overlay kept
in `overrides.db`; the API never writes `inventory.db`. The pipeline reads decisions read-only (it never writes them)
and, for `new_device` incidents only, closes the incident when it is acknowledged or expected.
`review` is `null` or `{status, snooze_until, version, decided_by, decided_at}` (`decided_by` is `app`;
the token id is not exposed). `attention` is derived: true only while `state` is `open` and no decision
covers it. `acknowledged` and `expected` cover it indefinitely; `snoozed` covers it strictly before
`snooze_until`, after which the incident returns to attention (the decision and its version are kept).
A snooze on an incident that later resolves stays as history with `attention` false. `GET /incidents`
also accepts `state=open|resolved|superseded`. There is no filter on review or attention.

`detector` is `large_upload`, `upload_deviation`, (additive, F5) `new_device`, (additive, F6-b)
`essential_absence`, or `dns_deviation`. An `essential_absence` incident also has bytes of 0 and its `evidence` is exactly
`{"reason_code":"essential_absent","absent_for_hours":Q,"threshold_hours":N}` (a count null if implausible);
no MAC, hostname, vendor or IP, any other key is dropped. A `new_device` incident
has `observed_bytes` and `threshold_bytes` of 0 and its `evidence` is exactly
`{"reason_code":"new_device_first_seen","randomized":false,"dwell_hours":N}` (`dwell_hours` null if the
stored value is implausible): never a MAC, hostname, vendor or IP; any other stored key is dropped. The
same shapes appear in the evidence pack.

A `dns_deviation` incident records aggregate DNS volume for one UTC hour. The legacy fields
`observed_bytes` and `threshold_bytes` carry query counts for this detector, including within
its evidence. DNS evidence includes `reason_code: "dns_deviation_threshold"`,
`unit: "queries"`, and the training reference, including `baseline_median_queries`. It contains
no DNS names or answers. DNS provenance accepts the known algorithm and 64-character lowercase
hexadecimal digests. Invalid provenance inside the evidence is null in the incident response and
omitted from the pack's evidence. An invalid top-level incident lineage is an empty string in the API.
If stored DNS evidence is unreadable or has another detector's shape, the API serves the incident's
hour and counts as DNS evidence, with unavailable baseline statistics set to null.
The evidence pack carries the same unit and counts.
In OpenAPI, `evidence` is a union of the four evidence shapes. Use the incident's `detector`
to choose the corresponding shape.

The incident `evidence` object also carries the time-of-day (tod) keys when the stored evidence has them:
`bucket_hours` (one of 1, 2, 3, 4, 6, 8, 12, 24), `cohort_is_weekend` (boolean), `cohort_bucket` (integer 0 to 23,
the bucket index `utc_hour // bucket_hours`, covering UTC hours `[b*bucket_hours, (b+1)*bucket_hours)`; dropped when it
is `>= 24 // bucket_hours`) and `cap_applied` (boolean, whether the cohort line was capped at the fixed large-upload
line). They are additive: a pooled incident omits all four, so its response is unchanged. A stored value outside
those types or bounds is dropped, never echoed. The evidence pack's `incidents` section applies the same rule.

Actions are `POST /incidents/{incident_id}/{action}?collector_id=...` with action `acknowledge`,
`snooze`, `mark-expected` or `clear` (removes the decision, which un-snoozes; a tombstone row keeps the version). Any status can move to
any other. The body is strict (unknown fields are 422; there is no free-text note):
`{"expected_version": n}`, plus `"until"` for snooze. `expected_version` is the incident's own decision
version: 0 when it has never had one, +1 on every write including `clear` (it never goes backwards). A stale value is
`409 version_conflict`, whose error body carries `current_version`. Every incident read (list and
detail) has `decision_version`: send it as `expected_version`. It stays above 0 after `clear`, when
`review` is null. It is unrelated to the device `identity_override_version`.

- `until`: RFC 3339 UTC (`Z` or `+00:00`, whole seconds), from 60 seconds to the cap after now. The cap
  is 7 days, configurable with `VIGIE_API_INCIDENT_SNOOZE_MAX_S` (at least 120). Anything else is
  `422 invalid_until`. The window is judged when a write is applied, so a replay of an accepted
  `X-Request-ID` request still succeeds after time has passed.
- Allowed on `open`, `resolved` and `superseded`: acknowledge, mark-expected, clear. Snooze needs an open
  incident (`409 incident_not_open`). `clear` with nothing to clear is `409 no_decision`.
- Scopes: `app` and `app rules:write` tokens only; `read-only`, `service` and `integration` get `403`.
  The usual per-token rate limit and body limit apply (`429`, `413`).
- Errors: `401`, `403 forbidden`, `404 incident_not_found` (also for another collector's incident),
  `409 version_conflict | idempotency_conflict | incident_not_open | no_decision`, `422`, `503`.
- Idempotency: only an explicit `X-Request-ID` replays: the first result for an identical body, and
  `409 idempotency_conflict` for a different one. Without it every call is applied or refused on its
  `expected_version` alone, so a stale retry is always `409 version_conflict`, never a replay. The
  incident must belong to `collector_id` (else 404) before any replay is served. The receipt key
  includes the action and incident, so reusing one request id for another action or incident is an
  independent request, not a conflict. A non-writer token gets 403 before the body is validated.
- Audit: `monitoring.incident.acknowledge | snooze | mark_expected | clear`, target the incident id,
  with the before/after review and the copied incident identity. `GET /events` shows these with
  `device_id: null` and the incident id in the summary.
- Retention: only the current decision is stored (history is in the audit log). A recurrence is a new
  incident with a new id, so a decision never carries over to it. Decision rows of incidents the pipeline
  has pruned are invisible, and (and cleared tombstones) are deleted (at most 100 per write, once older than 120 days).
- `expected` is a per-incident label, not a suppression. It does not touch baselines, the suspicious
  hours the detector tracks, or later incidents.

## Evidence pack

`POST /devices/{device_id}/evidence-pack` exports what Vigie knows about one device as a single document
for outside analysis. It is evidence with confidence, not a verdict. The response is the document itself (not the
`{ok, data}` envelope), sent as `Content-Disposition: attachment` with `Cache-Control: no-store`.

- Scopes: `app` and `app rules:write` only; `read-only`, `service` and `integration` get `403`, before the body is
  read (a malformed or non-UTF-8 body from such a token is still `403`; anonymous is `401`). The per-token rate
  limit and request body limit apply (`429`, `413`). The GUI stays read-only (GET only); an export button is future work.
- Body (strict, unknown fields are `422`; an absent body means the defaults):
  `{"redaction": "pseudonymized" | "minimal" | "full", "format": "json" | "markdown", "confirm_full": bool}`.
  `full` needs `confirm_full: true` (`422 confirmation_required`); an unknown level is `422 invalid_redaction`.
- Errors: `401`, `403 forbidden`, `404 not_found`, `413` (request body, or `pack_too_large` if a pack cannot be cut under
  256 KiB), `422`, `429`, `503 inventory_unavailable | audit_unavailable`. A merged alias resolves to the canonical
  device exactly like `GET /devices/{id}`; `subject.requested_ref` records the alias.
- Levels. `pseudonymized` (default): MACs become `mac-<8 hex>` (OUI kept only for non-randomized MACs), hostnames,
  mDNS names and the owner-set name/owner become `host-<8 hex>`, device/collector/incident ids `dev-`/`col-`/`inc-`,
  IP addresses only their class (`private-v4`, `ula`, `global-v6`, ...), baseline ids `base-<8 hex>`, identity-rule ids
  `rule-<8 hex>`; DHCP option 55, service kinds and timestamps stay raw. DHCP option 60 is device-supplied free text, so
  it stays readable only when it matches a short list of generic vendor classes (`MSFT 5.0`, `android-dhcp-13`,
  `dhcpcd-9.4.1`, `udhcp 1.35.0`, `Linux 5.15.0`) and is otherwise a `vc-<8 hex>` pseudonym. `minimal`: identifiers, names, addresses, option 60, baseline and rule ids are
  omitted, ids become `dev-1`, `dev-2`, timestamps are rounded to the hour. Exact incident `episode_start`/`last_hour`,
  byte counts and candidate scores remain at minimal; they can be matched against `GET /incidents` by a reader who holds
  a token, so treat a minimal pack as less identifying, not anonymous. `full`: raw values (device-supplied text
  is still sanitised and bounded). Pseudonyms are an HMAC under a random per-export salt that is never stored, so
  they are stable inside one pack and cannot be linked across packs.
- Format. JSON is `application/vnd.vigie.evidence-pack+json`: canonical (sorted keys, ASCII, no markup characters),
  `{schema: "vigie.evidence-pack", schema_version, generated_at, redaction, provenance, datasets, subject, sections,
  unknowns, search_queries, content_sha256}`. `content_sha256` is a checksum of the canonical body without itself (sorted keys, compact, ASCII, and `<`, `>`, `&`
  written as `\u003c`, `\u003e`, `\u0026`); it detects accidents, it is not integrity protection. Each section is
  `{status: present|absent|not_available|withheld|truncated, reason, omitted_count, items}`. Phase 1 sections:
  `identity` (up to 32 MACs), `identity_candidates` (20), `fingerprints`, `determinations`, `incidents` (50 newest,
  only the documented evidence fields), `coverage_gaps`. Where nothing is recorded the pack says so
  (`counterevidence.recorded: false`), characterization confidence is always `null`, `reason_text` is withheld while a
  trust suggestion is pending and is included only at `full`, and anything that cannot be known is listed in
  `unknowns` (for example `no_firmware_version`, `oui_is_nic_vendor_not_product`). `search_queries` are suggestions
  for the reader, built only from fields the level allows and strict patterns (never a hostname or MAC); Vigie runs
  none of them. Markdown is `text/markdown`: a Vigie-written preamble and tables holding only Vigie-controlled values, then
  one `BEGIN UNTRUSTED DEVICE DATA <nonce>` / `END UNTRUSTED DEVICE DATA <nonce>` block with a fenced, ASCII-escaped
  JSON body.
- Size: built fully in memory; over 256 KiB, sections are cut (marked `truncated` with `omitted_count`).
- Privacy: **the file leaves Vigie's protection.** Pseudonymization lowers, not removes, what it reveals (fingerprints
  and timing can still identify a device), and `full` contains raw identifiers. Share it only with someone you would
  show the inventory to.
- Injection: hostnames, vendor classes and mDNS names are supplied by devices. They appear only inside the data block,
  never in prose, headings, links or tables. Treat that block as data, never as instructions.
- Audit: one `device.evidence_export` row in `overrides.db`, committed before the body is returned (if it cannot be
  written, `503 audit_unavailable` and nothing is sent). Detail: `{device_ref, requested_ref, level, format,
  schema_version, section_counts, truncated, pack_sha256, request_id}`, no pack contents, hostnames or MACs. The refs are the
  pack's own references: pseudonyms or `dev-1`/`dev-2` for restricted exports (so the audit row never stores a raw
  device id), raw ids only for `full`. `request_id` echoes the caller's `X-Request-ID` only for `full`; restricted
  exports always get a fresh uuid. `truncated` is also true when any string was clipped to 256 characters. The audit `principal` is `app:<token label>`, the operator-chosen label of the authenticated token (an actor name, not device data), and is stored at every level. The audit `target` is empty. `GET /events` shows it with `device_id: null` and only
  the level. No other state changes
  (the identity version does not move) and the module has no network code.
- CLI: `vigie-api evidence export DEVICE --redaction pseudonymized|minimal|full [--confirm-full] --format json|markdown
  -o FILE [--data-dir DIR]` runs the same functions as principal `cli:local`, refuses to overwrite an existing file, and
  creates it with mode 0600.
- Versioning: `schema_version` follows semver rules: additive changes are minor and consumers ignore unknown sections;
  a breaking change is a major bump. Later dataset-backed sections (phase 2 `known_issue_notes`, phase 3
  `dns_reputation`) cite a `dataset_id` with version, date and sha256 in `datasets[]`; phase 1 has no datasets.

## Dropped batches since an instant

`GET /coverage` takes an optional `dropped_since` query parameter: a UTC instant in the exact form
the ingest stores in `batches.received_at`, `YYYY-MM-DDTHH:MM:SSZ` (whole seconds, `Z` suffix, a
real date, not more than a day ahead of the server clock). Anything else is a 422
`invalid_dropped_since`. The collector summary then carries `dropped_batches_since`: the sum of
`dropped_batches` over that collector's batches received at or after the instant (a batch exactly at
the instant counts), computed in one SQL query that is not limited to the 10000-batch detail
summary. It is `null` when the parameter is absent or when SQLite reports any operational error
(for example integer overflow); a caller must treat `null` as unknown, never as zero. The existing
`dropped_batches_in_retained_detail` and `summary_capped` keep their meaning.

`ct_unmapped_bytes_in_retained_detail`, `ct_unmapped_flows_in_retained_detail` and the LAN pair
`ct_lan_unmapped_bytes_in_retained_detail` / `ct_lan_unmapped_flows_in_retained_detail` (LAN-prefix
sources with no MAC, see `docs/monitoring.md`) are summed in SQL over every retained batch of the
collector, not just the newest 10000, so `summary_capped` does not limit them. Non-integer or
malformed `truncated` values count as 0. `ct_unmapped_exact` is `true` when those four sums are
this uncapped total; it is `false` (all four sums `0`) if SQLite reports an operational error such
as integer overflow. A caller must treat `false`, or an absent field from an older server, as
unknown. Coverage hour `reasons` is a free list of strings; `lan_unmapped_share` marks an hour
disqualified by the LAN-unmapped threshold (`docs/monitoring.md`).

## Probes

`GET /probes` is a read-only view of the bounded DNS and reachability probes (see "Probes" in
[monitoring](monitoring.md)). It needs the same bearer token as every other route and shares its
rate limit (429 with `Retry-After`). It reads one `pipeline_meta` row and writes nothing.

```
{"ok": true, "data": {
  "enabled": true, "written_at": 1790000000, "stale": false, "verdict": "normal",
  "targets": [{"id": "<target-id>", "kind": "dns_local", "state": "ok",
               "last_ok_at": 1790000000.5, "last_error_class": null,
               "last_latency_ms": 4, "episode_start": null}]}, ...}
```

- `enabled` is false when probes were never folded (no stored status) or were turned off. The
  other fields are then empty (`written_at` null, `targets` empty, `stale` false, `verdict`
  `unknown`).
- `stale` is true when the probe data cannot be trusted: the pipeline marked it unavailable
  (missing, invalid, future-dated or old file), the stored `valid_until` has passed (a stopped
  pipeline cannot rewrite an "ok"), `written_at` is more than 10 s in the future, or the status is
  unreadable. Targets are then reported as `state: "unknown"` and the verdict is `unknown`.
- `kind` is `dns_local`, `dns_upstream`, `tcp_lan`, or `unknown` for a status stored before the
  runner recorded kinds. `state` is `unknown`, `ok` or `outage`. `last_error_class` is one of
  `malformed`, `bad_id`, `rcode`, `no_answer`, `timeout`, `oserror`, `refused`, `unreachable`,
  `other`, or null. `last_latency_ms` is 0 to 5000.
- `verdict` is `normal`, `upstream_unreachable`, `router_resolver_down`, `vigie_blind` or `unknown`
  (table in [monitoring](monitoring.md)). Collector freshness is a chosen value, not from the spec: "fresh" means the newest `observation` batch across ANY collector was received within 900 s. With several collectors one blind collector would be masked by the others (only one collector exists today).
- The stored status is hostile data: a target with an invalid or duplicate id is dropped, at most
  10 are returned, and any other invalid value is replaced by null or `unknown`. No stored string
  is echoed unless it matched a fixed set or the id pattern `[a-z0-9_-]{1,32}`.

Probe transitions are ordinary events with no device (`device_id` null), served by `GET /events`
and filterable with `kind=`: `probe_outage` (3 consecutive failed attempts), `probe_recovered`
(3 successes, or the target was removed or its episode superseded), `probe_flapping` (more than 3
outage episodes for a target in one UTC day; further episodes of that day emit nothing) and
`probe_stale` (probe data unavailable, at most one per UTC day). Summaries carry the target id and
error class only. They are not incidents and are never delivered.

## Events feed filters

`GET /events` pages on insertion order and returns inventory events plus human actions. Two optional
query parameters are additive; a request without them returns exactly what it did before.

- `device_id` (1-64 characters) keeps only events whose `device_id` equals it (exact match, not a
  pattern). Events with `device_id: null` (rule, incident and evidence-export actions) never match it.
- `order=desc` pages newest first (`asc` is the default). Its `next_cursor` is the lowest row served per
  source and carries a direction tag, so a cursor is only valid with the order that produced it; the
  other order answers an enveloped 400 `invalid_cursor`. Rows inserted after the first page are not
  repeated or skipped by later pages. `kind` and `severity` combine with both.

The GUI uses `order=desc` with `device_id` and `kind` for its Events view and device timeline.

Example: `GET /events?order=desc&limit=25&device_id=<device-id>&kind=<kind>`.

## Essential devices (owner opt-in, record only)

The owner can mark devices that matter, with a per-device absence threshold. **This slice only
records the choice**: no sweep, detector, incident or notification uses it yet, and nothing is
marked by default. Marking is API/CLI only; the GUI stays read-only.

- `GET /devices/{device_id}/essential` returns `essential`, `absent_after_s`, `version`,
  `updated_at`, `updated_by` with `ETag: "<version>"` (`0` when never marked). 404 for an unknown
  device.
- `PUT /devices/{device_id}/essential` with `{"absent_after_s": <int>}` marks the device. The value
  has **no default** and must be an integer from 3600 (1 h) to 604800 (7 d); booleans, floats,
  strings and anything else are 422. Suggested for battery devices: 86400 (24 h).
- `DELETE /devices/{device_id}/essential` unmarks it (the stored value becomes null; the row and
  its version are kept).
- `GET /essential-devices` lists the marked devices (at most 32).

Both writes need a write token (read-only, service and integration tokens get 403), an `If-Match`
with the current essential `version` (428 missing, 400 malformed, 412 stale, so replaying a PUT
fails), the usual body and rate limits, and write an `audit_log` row (`device.essential.set` or
`.clear`). At most 32 devices can be marked (409 `too_many_essential`, enforced under the write
lock). A merged alias is 409 `device_merged` (mark the canonical device). Unmarking a device that is
not marked is 409 `not_essential`. The version is independent of `device_overrides.version`, so
marking never invalidates a pending merge suggestion.

Example: `PUT /devices/<device-id>/essential` with `If-Match: "0"` and `{"absent_after_s": 86400}`.

CLI (same rules, audited as `cli:local`): `python -m vigie_api essential list`,
`essential set <device-id> <seconds>`, `essential clear <device-id>`.
The CLI never creates or migrates `overrides.db`: a mistyped `--data-dir` creates nothing, a
missing, locked or newer database is a one-line error, and a database older than the build is
refused ("run the API image once to migrate it"). See the upgrade order in `docs/deploy.md`.

Unmarking works for a device that was merged after it was marked (it only needs to exist), which
frees its slot of the 32. Marking requires the canonical device. The essential ETag is its own
counter (`essential_devices.version`); it is not interchangeable with the `device_overrides` ETag of
`GET`/`PATCH /devices/{device_id}`.

Stored in `overrides.db` (migration to user_version 10). **Take a `vigie-backup` before deploying:**
the migration applies even with nothing marked, and an older api image refuses the newer database.
Known limitation for the later detector: a spoofed MAC of an essential device keeps it "seen".

## Web page sign-in

The API can let the web page sign people in with a username, password and one-time code, instead
of asking for a token. This is **off by default**, and **the web page does not use it yet**: the
page still asks for tokens. The packaged deployment does not forward the setting either (that
comes with the page, in PR 3), so there is no supported way to turn it on today. The routes below
are for the page's own use and are not in `api/openapi.yaml`.

Sign-in is on only when `VIGIE_UI_LOGIN_FILE` names an accounts file made with `vigie-api
ui-users`. A missing or unreadable file stops the API at startup. With it unset, `POST`, `GET` and
`DELETE /session` and `POST /session/activity` answer 404 `signin_off`, `GET /collectors` does not
exist, and nothing else changes.

### Deployment requirement

With sign-in on, the API runs **without trusting forwarded headers**, so failures are counted
against the real source address and an `X-Forwarded-For` header cannot move them. It must
therefore be reached directly over TLS, or through a proxy that keeps the browser-facing `Host`
and reaches the API over TLS. The `Origin` check below compares the `Origin` header with the
scheme and `Host` the API itself sees. A proxy that talks plain `http` to the API, or rewrites
`Host`, makes every session write fail. Because forwarded headers are never trusted, all browsers
behind a gateway that hides their addresses share one failure count (see Limits).

### Routes

Every response uses the usual envelope and carries `Cache-Control: no-store`.

| Route | Request | Success | Errors |
| --- | --- | --- | --- |
| `POST /session` | JSON object with exactly `username`, `password`, `code`, all strings; at most 8192 bytes; no repeated key | 200, `{"username": "alice", "session_key": "<key>"}` and the cookie | 401 `signin_failed`; 403 `request_rejected` (also when an `Authorization` header is sent without a valid `Origin` and `X-Vigie-UI` header), or 403 `forbidden` (an `Authorization` header is sent with them); 413 `payload_too_large`; 422 `invalid_request`; 429 `rate_limited` with `Retry-After`; 500 `internal_error` |
| `GET /session` | the cookie | 200, same body as sign-in; does not extend the session | 401 `unauthorized`; 403 `forbidden` without a session |
| `DELETE /session` | cookie, headers below | 200, empty envelope; ends the session and clears the cookie | 401, 403 as below |
| `POST /session/activity` | cookie, headers below | 200, empty envelope; with `X-Vigie-Input: 1` it restarts the idle limit | 401, 403 as below |
| `GET /collectors` | the cookie | 200, `[{"collector_id": "collector-a"}]`: collectors that have reported and are not revoked, by id, at most 100 | 401, 403 |

`signin_failed` is one answer for a wrong username, password or code, and for a code that was
already used. Reuse is tracked per account by time step: once a code for the current step has
succeeded, a code for an earlier step is refused too, even if it was never used. This history is
kept in memory, so a restart clears it and a code that was accepted can succeed once more while
its step is still in the accepted window. The sign-in body is never logged or quoted in an
error. A successful sign-in ends the session whose cookie the request carried, if any.

### Cookie

`__Host-vigie_session` holds the session id: `Path=/`, `Secure`, `HttpOnly`, `SameSite=Strict`, no
`Domain`, and no expiry (the server ends sessions, see Limits). Only a hash of the id is kept.
Browsers accept a `__Host-` cookie only over TLS from the host that set it.

### Headers on a session request

A request **without** an `Authorization` header is a session request, and the cookie decides who
it acts as. A cookie alone authenticates only the routes listed under "What a session may use";
`/healthz`, the public paths and unknown paths behave as they did before. A request **with** an
`Authorization` header takes the token path exactly as before and ignores the cookie. No cookie,
or one for a session that ended, answers 401 `unauthorized`.

| Header | Sent on | Meaning |
| --- | --- | --- |
| `Origin` | every change (anything but `GET`/`HEAD`), including sign-in | must equal the scheme, host and port the API was reached on |
| `X-Vigie-UI: 1` | every change | marks the request as the page's own |
| `X-Vigie-Session` | every change except sign-in | the `session_key` from sign-in; a wrong or missing key is 403 `session_changed` |
| `X-Vigie-Input: 1` | any request that should count as activity | restarts the idle limit, on reads as well as changes, but only together with the matching `X-Vigie-Session` key; without both, the request does not extend the session. `GET /session` never extends it |

A change that fails the `Origin`, `X-Vigie-UI` or content-type check is 403 `request_rejected`. A
body must be `application/json`. The page must send a real `Origin`: a request made with
`referrerPolicy: 'no-referrer'` shows `Origin: null` and is refused, so the page needs
`'same-origin'`. Reads need no `Origin` or key, but the browser must send the cookie.

### What a session may use

Only these routes. Every other protected route answers 403 `forbidden` to a session, even for a
person who could use it with a token.

- Reads: `GET /coverage`, `/probes`, `/devices`, `/devices/{device_id}`,
  `/devices/{device_id}/activity`, `/incidents`, `/incidents/{incident_id}`, `/events`,
  `/collectors`, `/session`.
- Changes: `POST /incidents/{incident_id}/snooze` and `/incidents/{incident_id}/{action}`,
  `POST /session/activity`, `DELETE /session`.

A session acts with the `app` scope. The audit record names the actor `app:ui.alice`; responses
that show who acted show only `app`.

### Limits

- A session ends after 30 minutes without activity and 12 hours after it began, whichever comes
  first, measured by the longer of the wall clock and the boot clock (on Linux `CLOCK_BOOTTIME`, which
keeps counting while the host is suspended; elsewhere the monotonic clock).
- Each account holds at most 5 sessions; a sixth sign-in ends the oldest.
- 5 failed sign-ins in 300 seconds from one source block that source with 429 and
  `Retry-After`. There is no lockout of an account or of everyone. Sources are grouped as the
  token failure limit groups them (an IPv6 address by its /64), so two addresses in one /64 share a
  failure count and a check slot.
- At most 2 password checks run at once, and one per source; others get 429 with `Retry-After: 1`.
  A source with recent failures also gets 429 with `Retry-After: 1` while a check from another
  source with recent failures is running.
- Sessions live in memory, so restarting the API ends every session.
- Session requests share the per-token request limit under the name `ui.alice`.
