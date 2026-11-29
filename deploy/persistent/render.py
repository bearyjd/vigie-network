#!/usr/bin/env python3
"""Render reviewed rootless Quadlets and an inert installation/rollback manifest.

Never executes Podman/systemctl, creates secrets/volumes, or installs into unit search paths.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path

# Pipeline stop grace. After SIGTERM the pipeline finishes its current pass, so Podman must not
# SIGKILL it first. The stop request reaches the delivery stage (delivery_runner._drain checks it
# before every claim), so the delivery cost after the signal is the one in-flight claim: claim
# (<= 5 s SQLite busy timeout, vigie_ingest/db.py BUSY_TIMEOUT_MS) + transmit deadline (30 s,
# delivery_types.py transmit_deadline_seconds) + complete (<= 5 s) = 40 s.
# The stages BEFORE delivery (batch backlog, stitch, sweep, purge, monitoring) are NOT bounded by
# the signal; the remaining 80 s is margin for them, not a guarantee. Keep this above the 40 s
# bound if either default changes. deploy/compose.yaml stop_grace_period must be >= it
# (deploy/tests/check_refs.py enforces that). systemd waits longer than Podman: the unit also
# runs ExecStop/rm after the stop returns.
PIPELINE_STOP_TIMEOUT_S = 120
PIPELINE_TIMEOUT_STOP_SEC = 150
DEFAULT_TIMEOUT_STOP_SEC = 45

_FIELDS = {
    "namespace",
    "image",
    "ingest_address",
    "ingest_port",
    "api_port",
    "collector_key_id",
}
_MOUNTS = {
    "ingest": (("raw", "rw"), ("inv", "rw")),
    "pipeline": (("raw", "ro"), ("inv", "rw"), ("overrides", "ro")),
    "api": (("inv", "ro"), ("overrides", "rw")),
}


# Probe unit (disabled by default; see docs/monitoring.md "Probes"). The private-address policy
# mirrors deploy/persistent/probe_runner.py (a test keeps them equal): RFC 1918 and ULA only.
_PROBE_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
_PROBE_DENIED = (ipaddress.ip_network("fd00:ec2::/32"),)
_PROBE_MAX_TARGETS = 10
# the directive only, so a mention of the token in the unit comments is never replaced
_PROBE_TOKEN = "IPAddressAllow=@PROBE_TARGET_IPS@"
_PROBE_STATE_NAME = "probe-state.json"  # must match VIGIE_PROBE_FILE below
_OPTIONAL = {
    "monitoring_large_upload_bytes",
    "monitoring_baseline",
    "monitoring_dns",
    "monitoring_dns_min_queries",
    "probes_enabled",
    "probe_allow",
}


def private_probe_address(value: object) -> str | None:
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    allowed = any(ip in n for n in _PROBE_NETS) and not any(
        ip in n for n in _PROBE_DENIED
    )
    return str(ip) if allowed else None


def _probe_allow(config: dict) -> tuple[str, ...] | None:
    """None when probes are disabled (the default); else the validated addresses."""
    enabled = config.get("probes_enabled", False)
    if type(enabled) is not bool:
        raise ValueError("probes_enabled must be a boolean")
    allow = config.get("probe_allow")
    if not enabled:
        if allow is not None:
            raise ValueError("probe_allow requires probes_enabled")
        return None
    if not isinstance(allow, list) or not 1 <= len(allow) <= _PROBE_MAX_TARGETS:
        raise ValueError(
            f"probe_allow must list 1..{_PROBE_MAX_TARGETS} private addresses"
        )
    addresses = tuple(a for a in map(private_probe_address, allow) if a is not None)
    if len(addresses) != len(allow) or len(set(addresses)) != len(addresses):
        raise ValueError(
            "probe_allow must hold distinct literal private (RFC 1918/ULA) addresses"
        )
    return addresses


def _probe_config_skeleton() -> str:
    """A runner config the owner completes. state_world_readable is on because the pipeline
    container runs as another uid and could not read the runner's default 0600 file."""
    skeleton = {
        "enabled": False,
        "state_file": f"/ABSOLUTE/PATH/TO/probe-volume/{_PROBE_STATE_NAME}",
        "state_world_readable": True,
        "targets": [],
    }
    return json.dumps(skeleton, indent=2) + "\n"


def _probe_units(ns: str, addresses: tuple[str, ...]) -> dict[str, str]:
    here = Path(__file__).parent
    service = (here / "probe.service").read_text(encoding="utf-8")
    timer = (here / "probe.timer").read_text(encoding="utf-8")
    return {
        f"{ns}-probe.volume": f"[Volume]\nVolumeName={ns}_probe\n",
        f"{ns}-probe.service": service.replace(
            _PROBE_TOKEN, "IPAddressAllow=" + " ".join(addresses)
        ),
        f"{ns}-probe-config.json": _probe_config_skeleton(),
        f"{ns}-probe.timer": timer.replace(
            "Unit=probe.service", f"Unit={ns}-probe.service"
        ),
    }


def render(config: dict) -> dict[str, str]:
    if (
        not isinstance(config, dict)
        or not _FIELDS <= set(config)
        or set(config) - (_FIELDS | _OPTIONAL)
    ):
        raise ValueError("configuration must contain only the documented fields")
    probe_addresses = _probe_allow(config)
    threshold = config.get("monitoring_large_upload_bytes", 1073741824)
    if type(threshold) is not int or not 1 <= threshold <= 2**50:
        raise ValueError("monitoring_large_upload_bytes must be an integer in 1..2**50")
    baseline = config.get("monitoring_baseline", "pooled")
    if baseline not in ("pooled", "tod"):
        raise ValueError("monitoring_baseline must be exactly 'pooled' or 'tod'")
    dns_enabled = config.get("monitoring_dns", False)
    if type(dns_enabled) is not bool:
        raise ValueError("monitoring_dns must be a boolean")
    dns_min_queries = config.get("monitoring_dns_min_queries", 200)
    if type(dns_min_queries) is not int or not 1 <= dns_min_queries <= 1_000_000:
        raise ValueError("monitoring_dns_min_queries must be an integer in 1..1000000")
    ns, image, key = (config[k] for k in ("namespace", "image", "collector_key_id"))
    if not isinstance(ns, str) or not re.fullmatch(r"vigie_[a-z0-9_]{1,32}", ns):
        raise ValueError("a dedicated vigie_ namespace is required")
    if not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("image must be a reviewed immutable local sha256 image ID")
    if not isinstance(key, str) or not re.fullmatch(r"[a-z0-9]{1,32}", key):
        raise ValueError("invalid collector key id")
    if not isinstance(config["ingest_address"], str):
        raise ValueError("ingest address must be a literal string")  # noqa: TRY004 -- configuration contract
    try:
        address = ipaddress.IPv4Address(config["ingest_address"])
    except (ValueError, TypeError, ipaddress.AddressValueError) as exc:
        raise ValueError(
            "ingest requires an explicit literal IPv4 LAN address"
        ) from exc
    if (
        address.is_unspecified
        or address.is_loopback
        or address.is_multicast
        or int(address) == 0xFFFFFFFF
    ):
        raise ValueError(
            "wildcard/loopback/multicast/broadcast ingest binds are forbidden"
        )
    ports = [config[k] for k in ("ingest_port", "api_port")]
    if (
        any(type(p) is not int or not 1024 <= p <= 65535 for p in ports)
        or ports[0] == ports[1]
    ):
        raise ValueError("two distinct unprivileged ports are required")
    result = {}
    for volume in ("raw", "inv", "overrides"):
        result[f"{ns}-{volume}.volume"] = f"[Volume]\nVolumeName={ns}_{volume}\n"
    if probe_addresses is not None:
        result.update(_probe_units(ns, probe_addresses))
    for role, mounts in _MOUNTS.items():
        if probe_addresses is not None and role == "pipeline":
            mounts = (*mounts, ("probe", "ro"))
        lines = [
            "[Unit]",
            f"Description=Vigie owned {role}",
            "StartLimitIntervalSec=3600",
            "StartLimitBurst=5",
        ]
        deps = (
            [f"{ns}-ingest.service"]
            if role == "api"
            else (
                [f"{ns}-ingest.service", f"{ns}-api.service"]
                if role == "pipeline"
                else []
            )
        )
        if deps:
            lines += ["After=" + " ".join(deps), "Wants=" + " ".join(deps)]
        lines += [
            "[Container]",
            f"Image={image}",
            "Pull=never",
            f"ContainerName={ns}_{role}",
            "User=10001",
            "Group=10001",
            "ReadOnly=true",
            "DropCapability=all",
            "NoNewPrivileges=true",
            "PidsLimit=256",
            # Memory= needs a newer Podman than 4.9; PodmanArgs works on both.
            # --stop-timeout: Podman 4.9's quadlet rejects a StopTimeout= key.
            "PodmanArgs=--memory=512m --cpus=1"
            + (
                f" --stop-timeout={PIPELINE_STOP_TIMEOUT_S}"
                if role == "pipeline"
                else ""
            ),
            "Tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m",
            "LogDriver=journald",
        ]
        lines += [f"Volume={ns}-{name}.volume:/{name}:{mode}" for name, mode in mounts]
        lines += ["Environment=VIGIE_INVENTORY_PATH=/inv/inventory.db"]
        if role != "api":
            lines += ["Environment=VIGIE_DATA_DIR=/raw"]
        if role != "ingest":
            lines += [
                "Environment=VIGIE_OVERRIDES_PATH=/overrides/overrides.db",
                "Environment=VIGIE_GUARD_OVERRIDES=1",
            ]
        if role == "pipeline":
            lines += [f"Environment=VIGIE_MONITORING_LARGE_UPLOAD_BYTES={threshold}"]
            lines += [
                f"Environment=VIGIE_MONITORING_BASELINE={baseline}",
                f"Environment=VIGIE_MONITORING_DNS={int(dns_enabled)}",
                f"Environment=VIGIE_MONITORING_DNS_MIN_QUERIES={dns_min_queries}",
            ]
            if probe_addresses is not None:
                lines += [f"Environment=VIGIE_PROBE_FILE=/probe/{_PROBE_STATE_NAME}"]
            lines += [
                "Environment=VIGIE_PIPELINE_INTERVAL_S=30",
                "Environment=VIGIE_HEALTH_FILE=/tmp/vigie-pipeline.ok",
                "Network=none",
                "Exec=python -m vigie_pipeline run --loop 30",
                "HealthCmd=python /usr/local/bin/healthcheck.py fresh /tmp/vigie-pipeline.ok",
                "HealthStartPeriod=120s",
            ]
        else:
            port = 8443 if role == "ingest" else 8444
            prefix = "vigie_tls" if role == "ingest" else "vigie_api_tls"
            for suffix in ("cert", "key"):
                lines += [
                    f"Secret={ns}_{role}_{suffix},target={prefix}_{suffix},uid=10001,gid=10001,mode=0400"
                ]
            command = f"Exec=python -m vigie_{role} --host 0.0.0.0 --port {port} --tls-cert /run/secrets/{prefix}_cert --tls-key /run/secrets/{prefix}_key"
            if role == "ingest":
                command += " --workers 1"
                lines += [
                    "Environment=VIGIE_SECRETS_DIR=/run/secrets",
                    f"Secret={ns}_collector_key_{key},target=collector_key_{key},uid=10001,gid=10001,mode=0400",
                ]
            lines += [
                command,
                f"PublishPort={address if role == 'ingest' else '127.0.0.1'}:{config[role + '_port']}: {port}".replace(
                    ": ", ":"
                ),
                f"HealthCmd=python /usr/local/bin/healthcheck.py http {port} {'/v1/batch --accept-4xx' if role == 'ingest' else '/healthz'}",
                "HealthStartPeriod=15s",
            ]
        lines += [
            "HealthInterval=30s",
            "HealthTimeout=15s",
            "HealthRetries=4",
            "HealthOnFailure=kill",
            "[Service]",
            "Restart=on-failure",
            "RestartSec=5s",
            "TimeoutStartSec=180",
            f"TimeoutStopSec={PIPELINE_TIMEOUT_STOP_SEC if role == 'pipeline' else DEFAULT_TIMEOUT_STOP_SEC}",
            "[Install]",
            "WantedBy=default.target",
        ]
        result[f"{ns}-{role}.container"] = "\n".join(lines) + "\n"
    return result


def write_bundle(config: dict, output: Path) -> None:
    files = render(config)
    # Refuse existing output, including symlinks; no clobber or privileged target writes.
    output.mkdir(mode=0o700)
    hashes = {}
    for name, text in files.items():
        with (output / name).open("x", encoding="utf-8") as stream:
            os.chmod(output / name, 0o600)
            stream.write(text)
        hashes[name] = hashlib.sha256(text.encode()).hexdigest()
    plan = {
        "version": 1,
        "namespace": config["namespace"],
        "image": config["image"],
        "files": hashes,
        "apply": "NOT IMPLEMENTED: independently review and collision-check before installing",
        "preconditions": [
            "cgroup v2, rootless Quadlet supported and user linger enabled",
            "exact image ID present; no pull/build",
            "namespace unit/container/volume names absent or proven owned",
            "five unique secrets provisioned, collector enrollment and database bootstrap complete",
            "ingest address reserved, DNS/certificate pins and free loopback/API ports verified",
            "validate with QUADLET_UNIT_DIRS isolated generator --user --dryrun before copying",
        ],
        "rollback": [
            "stop only generated pipeline/api/ingest units",
            "compare installed file hashes with this manifest; refuse drift",
            "restore only exact pre-install snapshots or remove exact newly created owned unit files",
            "daemon-reload after reviewed restoration",
            "retain all named volumes, secrets, network and private evidence",
        ],
        "router": "separate reviewed transaction; no router commands are executed",
    }
    with (output / "plan.json").open("x", encoding="utf-8") as stream:
        os.chmod(output / "plan.json", 0o600)
        json.dump(plan, stream, indent=2)
        stream.write("\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    write_bundle(config, args.output)


if __name__ == "__main__":
    main()
