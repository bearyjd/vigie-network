# Operations guide

Short guide for running the server stack in `deploy/`. Setup is in the top-level
[`README.md`](../README.md). A real rootless Podman loopback pilot has exercised synthetic ingest/API traffic, actual
mount boundaries, private creation modes and individual service restarts; see the
[2026-10-24 validation report](deployment-validation-2026-10-24.md). The
[2026-10-25 field status](monitoring-field-status-2026-10-25.md) records three healthy deployed
server roles, real router logging/signed parsed-DNS delivery and actual collector privileges.
The LAN correction now yields fresh source flags 0 while retaining earlier degraded history.
Controlled drain, portable stop/restart, API-only processing-age deployment, drop-in repair and
read-only-reconciled helper respawn passed. Natural rotation and host reboot/restore remain pending. That status
is historical: 48-hour soaks 1-3 have run since; soak 4 was running on 2026-11-09 (no
outcome claimed). A [bounded real-router pilot](router-validation-2026-10-24.md) separately validated temporary collection, ingest and inventory. Other commands
marked *unverified* still require their own operational validation.

## Collector LAN scope

Set all three collector configuration keys from the actual reviewed network:

| Key | Required deployment value |
|---|---|
| `lan_addr` | The router's IPv4 address on the observed LAN, used for multicast membership and on-link filtering |
| `lan_prefix` | That LAN's actual IPv4 prefix length |
| `lan_iface` | The actual LAN bridge/interface name used for IPv6 multicast membership |

The parser accepts omitted keys using builtin defaults; `--check` verifies syntax and credentials,
not that those defaults match the live network. A wrong selection can leave multicast unavailable
while DNS and HTTPS still work. Verify fresh source flags and actual multicast reception after a
reviewed correction/restart, retaining previously flagged history as degraded evidence.

## Permission model: three processes, three volumes

Ownership follows the PRP section 5 table. The deployed images' real mounts and write boundaries
were checked in an isolated synthetic pilot, alongside the existing bubblewrap tests. The entrypoint
uses `umask 077` so newly created private files, including fresh SQLite database/WAL/SHM files,
are 0600. This does not repair pre-existing file modes; inspect and handle existing volumes explicitly
before an upgrade. Directory restrictions remain part of the privacy model.

| Process | `inventory.db` | raw shards | `overrides.db` | Secrets |
|---|---|---|---|---|
| `ingest` (collector principal) | writes `collectors`, `batches`; no overrides | writes | **not mounted** | ingest TLS cert and key, `collector_key_<key_id>` |
| `pipeline` | writes derived tables (devices, observations, events) | reads | reads | none |
| `api` (app principal) | reads | **not mounted** | writes (labels, links, tokens, audit log) | its own TLS cert and key |

Mounts and writable paths, exactly as in `deploy/compose.yaml` (`deploy/tests/check_refs.py` fails if
this table and the compose file disagree):

| Volume | ingest | pipeline | api |
|---|---|---|---|
| vigie-raw | rw | ro | - |
| vigie-inv | rw | rw | ro |
| vigie-overrides | - | ro | rw |

Container paths: `vigie-raw` is `/raw` (`raw-YYYYMMDD.db` shards and the ingest `flock`),
`vigie-inv` is `/inv` (`inventory.db`), `vigie-overrides` is `/overrides` (`overrides.db`).
Writable paths per service, everything else is a read-only root filesystem:

- `ingest`: `/raw`, `/inv`, and the `/tmp` tmpfs (64 MB).
- `pipeline`: `/inv`, and `/tmp` (holds the heartbeat file).
- `api`: `/overrides`, and `/tmp`.

**Every consumer mount above is `:ro` where it was shown to work, and none is left `rw` for
convenience.** Specifically, the pipeline cannot write shards or `overrides.db`, and the api cannot
write `inventory.db` or see any shard.

How it is enforced, honestly:

- **Structural**: ingest never mounts the overrides volume, so it cannot forge tokens, links or
  rules. The api and the pipeline address `overrides.db` directly as `/overrides/overrides.db`
  (`VIGIE_OVERRIDES_PATH`); there is no symlink inside a volume ingest can write. Their entrypoint
  (`deploy/entrypoint.sh`) refuses to start (exit 70) if `VIGIE_OVERRIDES_PATH` is unset, lies inside
  the raw or inventory directory, or if a file or link named `overrides.db` exists anywhere in those
  directories (stale layout, or something planted by ingest). Nothing is deleted for you.
- **Keepers make the `:ro` mounts work.** A SQLite WAL database nobody has open loses its `-wal` and
  `-shm` files, and a reader on a read-only mount cannot recreate them: it fails with
  "unable to open database file" (tested). So each writer keeps ONE connection open for its
  lifetime: ingest holds `inventory.db` and every raw shard (new shards as they appear, released
  before retention deletes them), the pipeline loop holds `inventory.db`, the api holds
  `overrides.db`. Tested with a real read-only bind mount: readers succeed while the keeper runs, 300
  open/read/close cycles against a continuously committing writer produced no errors, and a reader
  after the writer was SIGKILLed saw a consistent snapshot. Single-use `--once` runs and
  `compose run` helpers hold nothing.
- **When a keeper is down, readers usually fail closed.** (A writer that crashed instead of closing
  cleanly can leave readable WAL sidecars, so a reader may see a stale but consistent snapshot; anything
  that must notice a dead writer needs its own freshness check.) The api answers 500 on inventory reads. The
  pipeline logs `overrides_unreadable` and runs with NO identity links and NO rules from
  `overrides.db` (it never treats an unreadable file as trust or as a grant), and a shard it cannot
  read leaves its batch pending for the next pass. Consequence worth knowing: while the api is down
  and its keeper gone, the pipeline can create separate devices for MACs a human had linked; the
  links apply again when the api is back, but already-created devices are not merged back by itself.
- In code as well: the api opens `inventory.db`, and the pipeline opens `overrides.db` and shards,
  with SQLite `mode=ro` plus `PRAGMA query_only=ON`. Containers run `read_only: true`,
  `cap_drop: [ALL]`, `no-new-privileges`, an explicit `user: 10001:10001`, a 64 MB `/tmp` tmpfs,
  512 MB memory and 1 CPU each, rootless.
- **No uid separation**: all three containers run as uid 10001, because files are created 0600 and
  rootless volumes have one owner. Separation is by mount and code, not by uid.
- **Ingest is a single worker.** It takes an exclusive `flock` on `/raw/.ingest.lock`. Never run two
  ingest containers on one raw volume and never put the volumes on NFS/SMB.
- **Layout change.** Earlier drafts used one `vigie_data` volume. There is no migration: move
  `inventory.db` and `raw-*.db` into the new volumes by hand, or start fresh.

**Incident delivery output.** Delivery is off by default and adds no mount. If you enable it, point `VIGIE_DELIVERY_FILE` at a path under a mount the pipeline can write; with the stock compose that is the inventory volume (`/inv/delivery-messages.jsonl`). The API mounts that volume read-only, so it can read the file but not modify it. Messages carry only a device alias (or, if opted in, a strictly validated name) and a relative link. See `docs/monitoring.md`. To ship the file to ntfy, use the separate, off-by-default sender (`deploy/persistent/ntfy_sender.py`); see "Incident delivery to ntfy" in `docs/monitoring.md`. The pipeline stays on `Network=none`.

## Backups

Back up **`overrides.db` only**, plus optionally the aggregate tables of `inventory.db`. **Never back
up the raw shards** (`raw-YYYYMMDD.db`): they hold per-client DNS history and are meant to expire.
Losing `overrides.db` loses human labels, group intents and API tokens; the control app keeps its own
enforcement state.

The `vigie-backup` CLI (inside the server image, or `uv run vigie-backup` from `server/`) does this
safely. It opens each source read-only, copies with SQLite's online backup, checks the copy (schema
`user_version`, expected tables, `integrity_check`, pipeline schema), and writes 0600 files plus a
`manifest.json` (sizes, `user_version`, sha256, UTC time) into an existing directory you own. The
directory must not be a symlink or group/world-writable, and no parent may be writable by others (a
sticky `/tmp`-style parent is fine). It never overwrites, removes only what it created on failure,
and refuses an empty or swapped source. **It has no restore command**: restore is the manual
procedure below.

Run it as a one-shot container, never `podman exec` into the API container (that would share the
API's 512 MiB cgroup). Placeholders only; mount the real volumes yourself:

```sh
podman run --rm --user 10001:10001 --memory 512m \
  -v <overrides-volume>:/ov -v <inventory-volume>:/inv -v <backup-dir>:/out:U \
  <server-image> vigie-backup backup --dest /out --overrides /ov/overrides.db --inventory /inv/inventory.db
podman run --rm --user 10001:10001 --memory 512m -v <backup-dir>:/out:U \
  <server-image> vigie-backup verify /out   # read-only: manifest, user_version, tables, integrity
# add --no-manifest to `verify` only for a manual copy that has no manifest
```

`vigie-backup` only reads. A one-shot container that WRITES to a live volume (a `sqlite3` shell, a
migration, a repair) must not run while the API runs: write through `podman exec` in the API
container, or stop the API first. A second writer on the same files can detach the API's WAL, so
its later writes go to a file other readers no longer see (seen on a standby; not reproduced in a
test).

The pipeline logs WARNING `prune_deferred_repeatedly` after 20 `prune_deferred
reason=overrides_changed` passes without a completed prune pass in between (passes skipped for
another reason, such as `prune_skipped`, neither count nor reset it). The count lives in memory: a
pipeline that restarts before 20 such passes never warns. The retired-MAC prune then deletes
nothing; it fails closed and loses nothing, but it does not clear on its own. Verified cause: the
pipeline (read-only mount) sees `overrides.db` with a `-shm` it cannot write and no live process
attached to the on-disk `-wal`/`-shm`, so SQLite moves `data_version` on every read. Two states
produce that; tell them apart first.

**Do NOT gracefully stop or restart the API** while you investigate: `podman stop`,
`podman restart`, `podman compose restart` and `systemctl restart` are all graceful. On a detached
WAL the API's shutdown checkpoint may write stale data over the file (UNVERIFIED).

1. **The API is running on a detached WAL.** How to tell: the API process still holds file
   descriptors to `overrides.db-wal (deleted)` (`podman exec <api> ls -l /proc/1/fd`, or
   `ls -l /proc/<api-pid>/fd` from the host; UNVERIFIED that PID 1 is the API process in every
   image). Every owner decision written since the detach exists ONLY in that unlinked WAL: killing
   the API discards all of them permanently. In this order:
   1. Note or export those decisions through the still-running API (GUI or API reads) so they can
      be re-entered.
   2. Take a read-only backup with `vigie-backup backup` and `verify` it (above). It reads the
      on-disk file, which does not hold those decisions either.
   3. Kill the API (`podman kill <api>`: its default signal is SIGKILL), not a stop.
   4. Check the file's integrity (`vigie-backup backup` into a fresh directory runs
      `integrity_check` on its copy) before starting the API again, then re-enter the decisions
      from step 1. That the restarted API reattaches and the warning stops is UNVERIFIED.
2. **No live holder, and the `-shm` cannot be written.** Nothing has the API's descriptors to a
   deleted WAL: the API is down, or crashed and left a 0-byte `-wal` and a `-shm` behind. The
   pipeline can never write the `-shm` (its mount is read-only), so the cure is an API attached
   to the on-disk files. A restart does not help if the API itself cannot write the `-shm` or
   `-wal` (for example files created by a one-shot container under another uid): with the API
   stopped, check `podman unshare ls -ln` on the volume and give `overrides.db`, `-wal` and `-shm`
   back to uid 10001 (`podman unshare chown 10001:10001 ...`, mode 0600), then start the API
   (UNVERIFIED end to end; the flap itself is verified in a test and in the server image).

A host directory you own appears as uid 0 inside the container, so the owner check would refuse
it: the `:U` option gives the directory to uid 10001 for the run (or run `podman unshare chown
10001:10001 <backup-dir>` once). The files it writes then belong to a host subuid, so `verify` also
has to run the same way (a one-shot container as above, or under `podman unshare`); a plain host-side
`vigie-backup verify` refuses them. A SIGKILL (OOM, `kill -9`) during `backup` can leave 0600 partial
files: the next run refuses to overwrite them (fail closed), so remove them by hand.

- **Run as the service user, or inside the container.** Reading a WAL database creates `-wal`/`-shm`
  beside it, so a source owned by another user is refused, and the service must keep `-shm`
  writable for the backup to read it while the service runs.
- **Memory is bounded, and bigger databases need a host-level backup.** Copies are held in memory.
  Measured peak growth is about 2.7x to 3.1x the database for `backup` and about 1.6x to 2.0x for
  `verify`, on top of a 20 to 30 MiB baseline. The CLI therefore refuses a database above 96 MiB
  (about 300 to 330 MiB peak, under the 512 MiB limit) with "database too large for the in-memory
  backup: use a host-level backup". Use `VACUUM INTO` (below) for anything larger.
- **CPU is bounded to about 2 minutes** by a process limit (a check stuck inside one SQLite step
  cannot be interrupted any other way, so the kernel stops the CLI then). The 30 s in-process budget
  is only a cheap first line of defence against runaway queries, not a hard bound.
- **`verify` is strict about hostile or leftover files.** It refuses a copy whose header is not the
  rollback-journal format the CLI writes, any `-wal`/`-shm`/`-journal` file next to it, a manifest
  entry without a lowercase 64-hex sha256 and an exact size, and an image that exceeds a value-size
  limit. A copy the apps have since opened (and switched to WAL) no longer verifies: verify first.
- **Verify with the same build that took the backup.** The `user_version` must match exactly, so an
  older backup fails `verify` after a release adds a migration.
- **The production image has an older SQLite than dev/CI.** The first run against the real volumes
  (`python:3.12-slim-bookworm`, libsqlite3 3.40.1) failed `integrity_check` with "unsafe use of
  json_extract()": before SQLite 3.45 that function is not innocuous, so `PRAGMA trusted_schema=OFF`
  rejects the inventory's expression indexes. The CLI therefore leaves `trusted_schema` at its
  default. The hostile-image bound is defensive mode + value-size limit + progress-handler budget + CLI CPU rlimit + memory cap. Dev
  and CI run SQLite 3.50, so tests cannot see this class of bug: after **any image rebuild**, smoke-test
  in the production image against a copy (never the live files):
  `podman run --rm --user 10001:10001 --memory 512m -v <copy-dir>:/in:ro -v <scratch-dir>:/out:U
  <server-image> vigie-backup backup --dest /out --inventory /in/inventory.db --overrides /in/overrides.db`,
  then verify the output with `podman run --rm --user 10001:10001 --memory 512m --network none -v <backup-dir>:/out:ro <image> vigie-backup verify /out` (a one-shot container; do not run it on the host).

**Host-level fallback (and anything above the cap).** Use `VACUUM INTO`, which writes a rollback
journal copy that `verify --no-manifest` accepts. Do not use `.backup`: on a WAL database it keeps the
WAL header, which `verify` refuses. The slim image has no `sqlite3` CLI, so run it from the host
against the volume (*unverified*):

```sh
podman volume ls | grep vigie-overrides                     # project prefix depends on the directory name
V=$(podman volume inspect deploy_vigie-overrides --format '{{.Mountpoint}}')
sqlite3 "$V/overrides.db" "VACUUM INTO '<safe path>/overrides-$(date +%F).db'"
```

A copy above the cap can only be checked by hand: `sqlite3 <copy> 'PRAGMA integrity_check; PRAGMA
user_version'` (expect `ok` and the schema version of the build you will restore onto).

Rootless volume paths are under your home directory and usually readable by your user; if not, use
`podman unshare`. Encrypt backups at rest (for example `age` or `gpg`); they contain token hashes and
your labels. Never `podman-compose down -v` without a backup: it deletes this volume.

**Restore (manual, there is no restore command).** The compose services use the volumes like this:
`ingest` writes `vigie-inv` (`inventory.db`) and `vigie-raw`; `pipeline` writes `vigie-inv` and reads
`vigie-overrides`; `api` writes `vigie-overrides` (`overrides.db`) and reads `vigie-inv`.

1. Take a fresh backup of the live files you are about to overwrite, so the restore can be undone.
2. Restore onto a **copy** first: put the verified backup in a scratch directory, open it with the
   same build (for example run `vigie-backup verify` on it, then start the API against it), and only
   then swap it in.
3. Stop **every service that uses the file you are replacing**. For `overrides.db`: `api` and
   `pipeline`. For `inventory.db`: `ingest`, `pipeline` and `api` (ingest keeps a WAL connection to
   it open; deleting its sidecars under a running ingest can lose committed data or corrupt it).
4. **Delete that database's sidecars first, and only that database's**: when replacing
   `overrides.db`, delete `overrides.db-wal`, `overrides.db-shm` and `overrides.db-journal`; when
   replacing `inventory.db`, delete `inventory.db-wal`, `inventory.db-shm` and `inventory.db-journal`.
   An overrides-only restore leaves the inventory sidecars untouched. A stale `-wal` left by a crash
   or an OOM kill is replayed onto the restored copy on first open and silently replaces it with the
   old live rows (the backup is lost; `integrity_check` still says `ok`).
5. Copy the verified backup over the database, then `chown 10001` and `chmod 0600` it.
6. Start the services you stopped.
7. After restoring `overrides.db`, expect the retired-device prune to refuse to delete anything
   (ERROR `overrides_rolled_back`, then `overrides_latched`, once the flag is on): the pipeline
   tracks the file's history on every pass, the flag on or off, so a restore made while the flag
   is off latches silently (DEBUG only) and is reported on the first pass after you turn it on.
   The latch stays even once the audit counter catches up, and it ends only when you delete all
   four rows `prune_overrides_seen`, `prune_overrides_audit_mark`, `prune_overrides_audit_id` and
   `prune_overrides_latched` of `stitch_state` in `inventory.db`; delete them only once the
   decisions you made since the backup are re-entered, because the prune deletes the MAC rows of
   a retired device the restored file no longer protects.

## Retention

Set in `deploy/.env` (read at container start, so recreate the service after editing:
`podman-compose up -d --force-recreate ingest`):

- `VIGIE_SHARD_RETENTION_DAYS` - raw shards (default 7, range 1-30, hard max 30). Purged at ingest
  startup and hourly.
- `batches` rows (dedupe records) are purged after 7 days; not configurable.
- `VIGIE_MAX_SPOOL_AGE_S` - how old a collector window may be (default 24 h).
- Retired transient devices (OFF by default; `VIGIE_PRUNE_RETIRED_MACS=1`, only 1/true/yes enable,
  any other value reads as off, pipeline service only). The deletion is irreversible and
  enabling it is the owner's decision. It needs a configured (non-revoked) collector, which
  gives the trusted clock below, and an `overrides.db` at the supported schema version; while it
  is off the pipeline never deletes anything and never touches observations, `mac_last_ip` or any
  inventory row, and it logs at most DEBUG. The only thing it writes is the history markers of
  `overrides.db` in `stitch_state` (`prune_overrides_seen`, `prune_overrides_audit_mark`,
  `prune_overrides_audit_id`, and the latch `prune_overrides_latched`), kept exactly as when it
  is on, so a restore or loss of `overrides.db` made while it is off is detected when you turn it
  on, and the first pass after that deletes nothing until you clear the markers. Retirement
  itself (stamping the device) is unchanged.
  When on: 90 days after the pipeline retired a device (a server-clock stamp,
  never earlier than the newest batch receipt or collector send time; counted on the older of the server clock and the
  oldest non-revoked collector's last accepted send time), its self-linked MAC rows in
  `inventory.db` are deleted, at most 1000 per pass, oldest first, together with the MAC's
  `mac_last_ip` row; the device row itself stays. A collector that falls silent holds the clock
  back until it is revoked (a WARNING names it after 7 days): revoke collectors you retire.
  `provision --force` resets a collector's last accepted send time to 0, which drops it from the
  clock until it next sends, as a revocation would.
  Devices that `overrides.db` refers to (names, groups, merges, rules, essential marks,
  decisions, suggestions you accepted or rejected) and devices still named by an open or
  suggested candidate (or one in a state this build does not know), a live suggestion, a
  rule attachment, or a row in one of seven tables (`monitoring_profiles`, `monitoring_incidents`,
  `monitoring_suspicious`, `monitoring_unavailable` by device id, or `measurements_hourly`,
  `monitoring_dirty`, `essential_activity` by MAC) that belongs to a collector registered in
  `collectors`, are never pruned. Monitoring profiles are kept indefinitely, so a device ever
  analysed for a known collector is protected from pruning. The
  device's `events` rows (`new device <MAC>`, `retired device <MAC> reappeared`) are not touched
  and keep the MAC until event retention exists (below). Nothing is pruned
  while `overrides.db` is missing or unusable, after it lost every lasting decision it once held (incident decisions do not count: they
  expire with their incident), or
  went back to an older state (a restored backup, a recreated file: the pipeline keeps the file's
  audit counter high-water mark and logs ERROR `overrides_rolled_back`; after a deliberate restore
  or removal delete the four rows `prune_overrides_seen`, `prune_overrides_audit_mark`,
  `prune_overrides_audit_id` and `prune_overrides_latched` of
  `stitch_state` to resume), or in a pass
  that could not read a batch. A randomized MAC that returns after being pruned gets a new device
  id. See `server/src/vigie_pipeline/README.md`.
- `mac_last_ip` (last observed address per MAC) is deleted with its MAC row by the retired-device
  prune above and is otherwise never pruned: it holds at most one row per MAC in observations, and
  devices are retired, not deleted, so it is bounded by the MACs ever seen. It is visible to every
  API token scope that can read `/devices` (no per-field gating); no IP addresses were exposed by
  the API before it was added.
- `incident_decisions` (human incident reviews, `overrides.db`) keeps the current decision only;
  history is in `audit_log`. Each incident write deletes up to 100 rows whose `decided_at` is older
  than 120 days and whose incident the pipeline has already pruned (incidents live 90 days).
  `VIGIE_API_INCIDENT_SNOOZE_MAX_S` caps a snooze (default 604800 = 7 days, minimum 120).
  `api_write_receipts` (all human-write idempotency records) has no retention and grows with writes.
  The scan position is kept in `incident_decision_prune`. Overrides schema 7 changed before any
  release: recreate an `overrides.db` migrated by an earlier branch build of it.
- Event and hostname retention (PRP section 9, 90 days) is **not implemented**: no setting exists, so
  `events` and hostnames in `inventory.db` are kept. Until it exists, never `VACUUM` `inventory.db` and never
  delete the newest `events` rows (see "Event cursors" in `server/README.md`).

Retention shortens how long raw data sits on disk; it is not a substitute for encrypting the volume.
Put the data directory on an encrypted filesystem (PRP section 9).

**Essential-device absence (off by default).** `VIGIE_ESSENTIAL_ABSENCE=1` enables observation
recording and alerts for marked devices after enough observed hours. Values `1`, `true`, and `yes`
enable it. Compose forwards the setting with `${VIGIE_ESSENTIAL_ABSENCE-0}`. Phone notices also
require delivery to be enabled and `essential_absence` in `VIGIE_DELIVERY_DETECTORS`.

The pipeline applies an additive inventory migration at startup. Verify a pre-upgrade inventory
snapshot with the current image and keep it for rollback. An older pipeline refuses the newer
pipeline schema.
Run ingest and pipeline from the same build before enabling observation recording. An older ingest
build cannot certify observations, so the detector must build fresh history from new batches.
See “Essential-device absence (F6)” in `docs/monitoring.md`.

**DNS volume deviation (off by default).** For Compose, set `VIGIE_MONITORING_DNS=1` and optionally
set `VIGIE_MONITORING_DNS_MIN_QUERIES` (default 200, integer 1 through 1,000,000). In the persistent
renderer, use the JSON fields `monitoring_dns` (boolean) and `monitoring_dns_min_queries` (integer).
Both settings go to the pipeline. The floor applies to the observed hourly DNS median used as a
reference. For notifications, explicitly allowlist `dns_deviation` in `VIGIE_DELIVERY_DETECTORS`
and enable delivery. See [DNS volume deviation (F7)](monitoring.md#dns-volume-deviation-f7).

The pipeline applies additive inventory migration v13 at startup, including when the detector is
off. Verify a pre-upgrade inventory snapshot with the old image. To roll back to the old build,
restore that inventory snapshot along with the previous image. This migration touches inventory
only. Follow the existing backup policy for overrides and leave raw shards out of backups.

## Upgrades and migrations

1. `git pull`, then `podman build -f deploy/Containerfile -t localhost/vigie-server:dev .` (or a new
   `VIGIE_IMAGE_TAG`).
2. `podman-compose up -d` recreates changed services.
3. **Schema ownership**: ingest owns `devices`, `observations`, `collectors`, `batches`. The pipeline
   **refuses to migrate ingest-owned tables** unless started with `--migrate`. After an upgrade that
   changes ingest's schema, start ingest first (it migrates on open), or run the pipeline once with
   migration:
   `podman-compose run --rm --no-deps pipeline python -m vigie_pipeline run --once --migrate`.
   The pipeline refuses a **newer** schema than it understands (`SchemaVersionError`); that is how a
   downgrade is caught.
4. In `--loop` mode a `SchemaVersionError` ends the process; compose restarts the pipeline
   (`restart: on-failure`) until the schema matches. On a fresh stack the pipeline therefore
   restarts a few times until `provision-collector.sh` has created `inventory.db`; that is expected.
5. `overrides.db` is migrated by the api at startup (it creates and migrates the file).
   **The essential-devices release moves `overrides.db` from user_version 9 to 10** (one new table,
   `essential_devices`, additive and forward-only). The api applies it at startup even when nothing is
   marked essential and the feature has no effect yet. Order matters:
   1. Take the pre-deploy `vigie-backup backup` and `verify` it **with the old image**:
      `vigie-backup` requires an exact `user_version` match, so after the migration a scheduled
      backup job still on the old image fails, and so does `verify` of a v10 copy with the old image.
   2. **Any** new-image `vigie-api` command that opens `overrides.db` through `open_overrides`
      (`tokens`, `evidence`, `dataset`, and the API itself) runs the migration. Never run one against
      the live volume before the API is upgraded: the old API then refuses v10 and crash-loops.
      (`vigie-api essential` is the exception: it never creates or migrates, and refuses a
      database older than the build with "run the API image once to migrate".)
   3. Rollback is the old image **plus** a restore of the v9 backup. Restoring only the image leaves
      a v10 database that the old API refuses (`overrides schema v10 is newer than this build`).
   4. Ingest never opens `overrides.db`. An old pipeline image keeps working: it opens it
      read-only and ignores the new table.
6. Roll back by restoring the previous image tag **and** the pre-upgrade backup of the data. A schema
   that moved forward cannot be moved back, and an older api refuses a newer `overrides.db` (see 5.3):
   keep a verified backup or a copy of the data volume before any upgrade that bumps a schema
   version (`podman volume export`, *unverified*).

## Rotating the server certificates (SPKI pin)

Ingest and the api have separate certificates. Only the **ingest** certificate is pinned by the
collector, which takes **two** pins (`pin1`, `pin2`, 64 lowercase hex characters, different from each
other), so a rotation never has a moment where the router rejects the server. The order matters:
the router must learn the next pin BEFORE the server switches.

1. Generate the next ingest certificate somewhere else:
   `VIGIE_CERT_SAN=... ./gen-certs.sh --out ./certs-next` (default role `ingest`) and note its hex pin.
2. On the router edit `/etc/vigie/collector.conf`: keep the current pin as `pin1`, set the **next** pin as
   `pin2`, restart the collector. Confirm it still connects.
3. Only then switch the server: `podman secret rm vigie_tls_cert vigie_tls_key`,
   `podman secret create vigie_tls_cert certs-next/server.crt`,
   `podman secret create vigie_tls_key certs-next/server.key`, then
   `podman-compose up -d --force-recreate ingest`. `gen-certs.sh --force` regenerates in place without
   publishing the new pin first, so it is for first setup and broken installs, not for rotation.
4. Once the collector connects with the new certificate, put the new pin in `pin1`, choose another
   spare for `pin2`, and restart the collector.
5. The api certificate rotates independently: `./gen-certs.sh --role api --out ./certs-api-next`,
   replace `vigie_api_tls_cert` / `vigie_api_tls_key`, `podman-compose up -d --force-recreate api`,
   and update the control app's trust anchor (`--cacert` / pinned certificate).

Skipping step 2 means the collector rejects the server and spools (RAM only, bounded) until you
fix the router config.

## Rotating a collector key

1. `deploy/provision-collector.sh rtr-1 k2` creates the key `collector_key_k2`, prints the router
   config and the `scp -O` line. The key file is `collector-rtr-1/key-k2`; the old one is untouched.
2. Add `collector_key_k2` to `compose.yaml` (ingest `secrets:` and top-level `secrets:`) as the script prints,
   register the collector (the script does it when the secret is listed): the row's `key_id` becomes `k2`
   **immediately**; re-running the script for an already registered collector does the same.
3. `podman-compose up -d --force-recreate ingest`.
4. Copy the new key to the router (`scp -O`), set `key_id=k2` in `collector.conf`, restart the collector.
   Batches signed with the old key fail with a uniform 401 from the moment the row switches, so do steps
   2-4 together; the collector spools meanwhile.
5. Remove `collector_key_k1` from compose and `podman secret rm collector_key_k1` when done.

Revoking a collector: `podman-compose run --rm --no-deps ingest python -m vigie_ingest.admin revoke rtr-1`.
A revoked collector is rejected with 401 even for batches it already delivered. Re-provisioning a revoked
collector needs `admin provision --force` (it resets the sequence state).

## API tokens

`podman-compose run --rm --no-deps api python -m vigie_api tokens create --id control-app` prints the
token once (stdout) and stores only its SHA-256. `tokens revoke control-app` revokes it. Rotate by creating
a second token, switching the control app, then revoking the first.

For a control app that obtains human approval of standing identity rules, issue its token with
`tokens create --id control-app --rules-write`. This grants `rules:write` in addition to ordinary
app access. Existing app tokens keep ordinary write access but cannot create or revoke rules.
Service/integration and read-only tokens cannot approve rules. Vigie records the app token id;
the control app is responsible for obtaining the human's approval (D6 remains pending).
See [the API contract](api.md) for identity decisions and version guards.

## Health and logs

`podman-compose ps` shows the healthchecks (`deploy/healthcheck.py`):

- ingest: a TLS request to `/v1/batch`; a 4xx answer (it has no GET route, so 405) means up, **a 5xx
  never counts as healthy**.
- api: `GET /healthz` must return 200.
- pipeline: a heartbeat file in `/tmp` that the loop touches after every **successful** pass. It is
  unhealthy once the last good pass is older than 3 x `VIGIE_PIPELINE_INTERVAL_S` (default 30, so 90
  seconds), so a failing, stuck, or schema-less loop shows up; plain liveness would not. It starts
  with a 120 s grace period, and on a fresh stack stays unhealthy until a collector exists (the
  pipeline restarts until ingest has created the schema).

Healthy on a fresh stack therefore takes a couple of minutes, not seconds.

Every service is checked every 30 s with a 15 s timeout and 4 retries, the same in `compose.yaml`
and in the rendered quadlets. The quadlets kill a service that becomes unhealthy
(`HealthOnFailure=kill`); `compose.yaml` sets no such action, so there it is only marked unhealthy.

The timeout and retries absorb short disk stalls on a CPU-limited container, where merely starting
the check process is slow. On the pilot standby (Podman 4.9.3), check runs that overran the old 5 s
timeout took up to about 40 s end to end, and a working ingest was killed by runs of under 15 s. Some
runs exceeded 15 s, but never more than two in a row for one container.

On a responsive host a hung ingest or api becomes unhealthy within about 3.5 minutes (a check already
in flight, then 4 x (30 s + 15 s)). A wedged pipeline takes about 5 minutes at the default
`VIGIE_PIPELINE_INTERVAL_S=30`, because its heartbeat must first be older than 3 intervals; a longer
interval adds to that. These are estimates, not upper bounds: Podman 4.9.3 does not interrupt a check
that overruns, it counts it as failed after it returns, so a stalled host delays detection further.
The script's own 3 s network timeout applies to each blocking socket operation.

An already deployed install does not pick up new values by itself. With compose, recreate the
containers (`podman-compose down`, without `-v`, then `podman-compose up -d`). With quadlets that
were edited by hand, such as a standby, change only these two lines in each of
`<namespace>-ingest.container`, `<namespace>-pipeline.container` and `<namespace>-api.container`
(do not overwrite hand-edited files with a fresh render):

```
HealthTimeout=5s    ->  HealthTimeout=15s
HealthRetries=3     ->  HealthRetries=4
```

Then, as the service user, run `systemctl --user daemon-reload` and restart the three
`<namespace>-<role>.service` units. No image rebuild is needed.

`podman-compose logs -f pipeline` shows `run_complete` and `run_failed` records. Ingest's pre-auth
limiter keys on the peer address, so check the rootless network mode keeps the real source address
(`podman info --format '{{.Host.RootlessNetworkCmd}}'`).

## Stopping

The pipeline installs SIGTERM and SIGINT handlers that only write to a self-pipe (no locks, so a
signal landing mid-wait cannot deadlock). It stops sleeping at once, starts no new pass, lets the
current pass finish, logs `stopped` and exits 0. A second signal forces exit. Python is PID 1 here
and the kernel drops a default-disposition SIGTERM for PID 1; an installed handler is delivered, so
a plain `podman stop` is graceful with no custom stop signal.

Stop grace must exceed the pipeline stop bound. The stop request reaches the delivery stage: after
the signal it claims nothing new, so only the in-flight claim finishes. That claim can cost about
40 s (claim and complete each wait up to the 5 s SQLite busy timeout, plus the 30 s transmit
deadline). The stages before delivery (batch backlog, stitch, sweep, purge, monitoring) are NOT
bounded by the signal and run to completion; the 120 s grace (compose `stop_grace_period`, quadlet
`--stop-timeout=120` in `PodmanArgs=`, `TimeoutStopSec=150`) leaves about 80 s of margin for them,
which is a margin, not a guarantee (a large backlog can exceed it and the container is then
SIGKILLed). Raising `VIGIE_DELIVERY_TRANSMIT_DEADLINE_S` means raising the grace too
(`check_refs.py` checks the defaults). Ingest and api keep the defaults (uvicorn stops in under a
second).

podman-compose reads `stop_grace_period` only for `down`, `stop` and `restart` (it passes it as
`-t`); it never emits `podman run --stop-timeout`. A plain `podman stop` on a compose-created
container, or the host-shutdown `podman-restart.service` path, therefore still gets Podman's 10 s
default. `stop_signal` is passed through but cannot extend the time, and there is no per-service
passthrough for the stop timeout, so on compose use `podman-compose down`/`stop` for a graceful
stop. The quadlet install is not affected (`--stop-timeout` is set on the container).

Limits: a forced second signal exits immediately and can leave a delivery row in `sending` until
its 300 s lease expires (it is then retried). `--once` installs no signal handler (SIGTERM kills it
at once), and neither does the early startup before the handlers are installed. Images built before this change still ignore SIGTERM (wait, then SIGKILL, exit
137): for those, the cutover runbook sends a timed SIGINT during the idle wait.

## Reboots

Containers use `restart: unless-stopped`, but nothing restarts rootless containers after a reboot by
itself. Both of these are needed (*unverified on this host*):

1. `sudo loginctl enable-linger $USER`: lets your user services run without a login session.
2. `systemctl --user enable --now podman-restart.service`: starts containers whose restart policy
   matches at boot. Read `systemctl --user cat podman-restart.service` first: older podman versions
   start only `--restart=always` containers and would skip these (`unless-stopped`); newer ones also
   include `unless-stopped`. If yours does not, generate Quadlet or `podman generate systemd` units
   instead. Then reboot once and check `podman-compose ps`.

## Server-side rollback

Everything the server side created, undone (run in `deploy/`; the router side is in the README):

```sh
podman-compose down            # removes the containers, KEEPS the volumes (data survives)
podman-compose down -v         # ALSO deletes vigie-raw, vigie-inv and vigie-overrides:
                               # raw history, the inventory, labels and API tokens. Back up first.
podman secret ls               # then remove what you created:
podman secret rm vigie_tls_cert vigie_tls_key vigie_api_tls_cert vigie_api_tls_key collector_key_k1
rm -rf certs certs-api collector-rtr-1 .env            # local key material and config
# firewall: undo each rich rule you added (README has the exact commands), then
sudo firewall-cmd --reload
```

## Supply chain

The base image and the uv image are pinned by `@sha256` digest in `deploy/Containerfile`, and the
build backend (hatchling and its dependencies) by `deploy/build-constraints.txt`. The digests were
looked up through the registries' HTTP APIs, not by pulling or building, and the first real build
may show they need a refresh. `python3 -I deploy/tests/check_refs.py --release` fails when either
image is not `tag@sha256` pinned, when the Python tag's minor differs from the `requires-python`
lower bound in `server/pyproject.toml`, or when the uv tag is not a version. The CI `gate` job also
builds `deploy/Containerfile` (no push) through `scripts/image_smoke.sh` and asserts Python 3.12.x,
that `vigie_api`, `vigie_ingest` and `vigie_pipeline` import, and that the user is uid 10001. The runtime stage has pip, setuptools and wheel removed. Not covered: pinning
build dependencies by hash, scanning the image, signing it.
