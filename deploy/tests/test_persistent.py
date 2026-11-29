"""Behavioral contracts for an inert persistent deployment renderer."""

import importlib.util
import re
import sys
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "persistent_render", Path(__file__).parents[1] / "persistent" / "render.py"
)
render = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = render
SPEC.loader.exec_module(render)


HEALTH_SPEC = importlib.util.spec_from_file_location(
    "persistent_healthcheck", Path(__file__).parents[1] / "healthcheck.py"
)
healthcheck = importlib.util.module_from_spec(HEALTH_SPEC)
HEALTH_SPEC.loader.exec_module(healthcheck)

ROLES = ("ingest", "pipeline", "api")


def config(**updates):
    value = {
        "namespace": "vigie_test",
        "image": "sha256:" + "a" * 64,
        "ingest_address": "192.0.2.20",
        "ingest_port": 18443,
        "api_port": 18444,
        "collector_key_id": "k1",
    }
    value.update(updates)
    return value


class RendererTests(unittest.TestCase):
    def test_mount_and_secret_boundaries_and_local_api(self):
        files = render.render(config())
        ingest = files["vigie_test-ingest.container"]
        api = files["vigie_test-api.container"]
        pipeline = files["vigie_test-pipeline.container"]
        self.assertIn("PublishPort=192.0.2.20:18443:8443", ingest)
        self.assertIn("PublishPort=127.0.0.1:18444:8444", api)
        self.assertNotIn("/overrides", ingest)
        self.assertNotIn("/raw", api)
        expected = {
            "ingest": ["raw.volume:/raw:rw", "inv.volume:/inv:rw"],
            "pipeline": [
                "raw.volume:/raw:ro",
                "inv.volume:/inv:rw",
                "overrides.volume:/overrides:ro",
            ],
            "api": ["inv.volume:/inv:ro", "overrides.volume:/overrides:rw"],
        }
        for role, mounts in expected.items():
            text = files[f"vigie_test-{role}.container"]
            self.assertEqual(
                [line for line in text.splitlines() if line.startswith("Volume=")],
                ["Volume=vigie_test-" + mount for mount in mounts],
            )
            for setting in [
                "User=10001",
                "Group=10001",
                "DropCapability=all",
                "ReadOnly=true",
                "NoNewPrivileges=true",
                "Pull=never",
                "PidsLimit=256",
                "Restart=on-failure",
            ]:
                self.assertIn(setting, text)
        self.assertIn("target=collector_key_k1,uid=10001,gid=10001,mode=0400", ingest)
        self.assertNotIn("Secret=", pipeline)
        self.assertNotIn("vigie_test_ingest_key", api)
        self.assertIn("StartLimitBurst=5", api)

    def test_recovery_dependencies_order_without_cancelling_own_restart(self):
        files = render.render(config())
        for role in ("api", "pipeline"):
            text = files[f"vigie_test-{role}.container"]
            self.assertIn("After=vigie_test-ingest.service", text)
            self.assertIn("Wants=vigie_test-ingest.service", text)
            self.assertNotIn("Requires=", text)
            self.assertIn("Restart=on-failure", text)
            self.assertIn("StartLimitBurst=5", text)

    def test_monitoring_threshold_default_override_and_bounds(self):
        key = "monitoring_large_upload_bytes"
        default = render.render(config())["vigie_test-pipeline.container"]
        self.assertIn(
            "Environment=VIGIE_MONITORING_LARGE_UPLOAD_BYTES=1073741824", default
        )
        custom = render.render(config(**{key: 2**50}))["vigie_test-pipeline.container"]
        self.assertIn(
            f"Environment=VIGIE_MONITORING_LARGE_UPLOAD_BYTES={2**50}", custom
        )
        for invalid in (0, -1, True, "1073741824", 2**50 + 1):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                render.render(config(**{key: invalid}))

    def test_monitoring_baseline_selector_default_override_and_strict_values(self):
        key = "monitoring_baseline"
        default = render.render(config())["vigie_test-pipeline.container"]
        self.assertIn("Environment=VIGIE_MONITORING_BASELINE=pooled", default)
        custom = render.render(config(**{key: "tod"}))
        self.assertIn(
            "Environment=VIGIE_MONITORING_BASELINE=tod",
            custom["vigie_test-pipeline.container"],
        )
        for role in ("ingest", "api"):
            self.assertNotIn(
                "VIGIE_MONITORING_BASELINE", custom[f"vigie_test-{role}.container"]
            )
        for invalid in ("", "TOD", " tod", "pooled-median-v1", None, True, ["tod"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                render.render(config(**{key: invalid}))

    def test_monitoring_dns_defaults_overrides_and_validation(self):
        flag = "VIGIE_MONITORING_DNS"
        floor = "VIGIE_MONITORING_DNS_MIN_QUERIES"
        default = render.render(config())["vigie_test-pipeline.container"]
        self.assertIn(f"Environment={flag}=0", default)
        self.assertIn(f"Environment={floor}=200", default)
        custom = render.render(config(monitoring_dns=True, monitoring_dns_min_queries=1))
        pipeline = custom["vigie_test-pipeline.container"]
        self.assertIn(f"Environment={flag}=1", pipeline)
        self.assertIn(f"Environment={floor}=1", pipeline)
        upper = render.render(config(monitoring_dns_min_queries=1_000_000))
        self.assertIn(f"Environment={floor}=1000000", upper["vigie_test-pipeline.container"])
        for role in ("ingest", "api"):
            environment = custom[f"vigie_test-{role}.container"]
            self.assertNotIn(f"Environment={flag}=", environment)
            self.assertNotIn(f"Environment={floor}=", environment)
        for invalid in (1, "true", None):
            with self.subTest(flag=invalid), self.assertRaises(ValueError):
                render.render(config(monitoring_dns=invalid))
        for invalid in (0, -1, True, "200", None, 1_000_001):
            with self.subTest(floor=invalid), self.assertRaises(ValueError):
                render.render(config(monitoring_dns_min_queries=invalid))

    def test_invalid_or_injected_config_rejected(self):
        for updates in [
            {"namespace": "dev"},
            {"namespace": "vigie_x\n[Service]"},
            {"image": "latest"},
            {"image": "sha256:" + "a" * 64 + "\nExec=x"},
            {"ingest_address": "0.0.0.0"},
            {"ingest_address": "127.0.0.1"},
            {"ingest_address": "host.example"},
            {"ingest_address": 3221226004},
            {"ingest_port": True},
            {"api_port": 18443},
            {"collector_key_id": "x,target=/etc/passwd"},
            {"extra": "unexpected"},
        ]:
            with self.subTest(updates=updates), self.assertRaises(ValueError):
                render.render(config(**updates))

    def test_write_never_overwrites_existing_or_symlink_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "rendered"
            render.write_bundle(config(), output)
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            with self.assertRaises(FileExistsError):
                render.write_bundle(config(), output)
            alias = Path(tmp) / "alias"
            alias.symlink_to(output)
            with self.assertRaises(FileExistsError):
                render.write_bundle(config(), alias)
            self.assertTrue((output / "plan.json").is_file())


# Keys accepted by the Podman 4.9 quadlet generator in each section. Derived from
# podman-systemd.unit(5) for 4.9 (from memory of the 4.9 docs; confirmed empirically
# only for the keys this renderer emits, on 4.9.3). Memory= is NOT here: it needs a newer Podman.
ALLOWED_QUADLET_KEYS_4_9 = {
    "Unit": {
        "Description",
        "After",
        "Wants",
        "StartLimitIntervalSec",
        "StartLimitBurst",
    },
    "Container": {
        "Image",
        "Pull",
        "ContainerName",
        "User",
        "Group",
        "ReadOnly",
        "DropCapability",
        "NoNewPrivileges",
        "PidsLimit",
        "PodmanArgs",
        "Tmpfs",
        "LogDriver",
        "Volume",
        "Environment",
        "Network",
        "Exec",
        "Secret",
        "PublishPort",
        "HealthCmd",
        "HealthStartPeriod",
        "HealthInterval",
        "HealthTimeout",
        "HealthRetries",
        "HealthOnFailure",
    },
    "Service": {"Restart", "RestartSec", "TimeoutStartSec", "TimeoutStopSec"},
    "Install": {"WantedBy"},
    "Volume": {"VolumeName"},
}


def emitted_keys(files):
    found = {}
    for name, text in files.items():
        section = None
        for line in text.splitlines():
            if line.startswith("["):
                section = line.strip("[]")
            elif line:
                found.setdefault(section, set()).add(line.split("=", 1)[0])
    return found


class StopGraceTests(unittest.TestCase):
    def test_pipeline_stop_timeout_covers_the_drain_bound_and_systemd_waits_longer(
        self,
    ):
        files = render.render(config())
        pipeline = files["vigie_test-pipeline.container"]
        stop = render.PIPELINE_STOP_TIMEOUT_S
        # claim (5) + one last transmit deadline (30) + complete (5), see the render.py derivation
        self.assertGreaterEqual(stop, 5 + 30 + 5)
        self.assertIn(f"--stop-timeout={stop}", pipeline)
        self.assertIn(f"TimeoutStopSec={render.PIPELINE_TIMEOUT_STOP_SEC}", pipeline)
        self.assertGreater(render.PIPELINE_TIMEOUT_STOP_SEC, stop)

    def test_ingest_and_api_keep_default_stop_behaviour(self):
        for role in ("ingest", "api"):
            text = render.render(config())[f"vigie_test-{role}.container"]
            self.assertNotIn("--stop-timeout", text)
            self.assertIn("TimeoutStopSec=45", text)


def quadlet_health(role):
    text = render.render(config())[f"vigie_test-{role}.container"]
    return {
        key: int(re.search(rf"^Health{key}=(\d+)s?$", text, re.M).group(1))
        for key in ("Interval", "Timeout", "Retries")
    }


def compose_health():
    text = (Path(__file__).parents[1] / "compose.yaml").read_text()
    result = {}
    for role in ROLES:
        service = re.search(rf"^  {role}:\n((?:    .*\n|\n)+)", text, re.M).group(1)
        block = service.split("    healthcheck:\n", 1)[1]
        result[role] = {
            key.title(): int(
                re.search(rf"^      {key}: (\d+)s?$", block, re.M).group(1)
            )
            for key in ("interval", "timeout", "retries")
        }
    return result


class HealthTimingTests(unittest.TestCase):
    def test_check_timeout_tolerates_a_short_stall(self):
        # Check runs of about 13 s during a short disk stall got a working ingest killed.
        for role in ROLES:
            self.assertGreaterEqual(quadlet_health(role)["Timeout"], 15, role)
            self.assertGreaterEqual(quadlet_health(role)["Retries"], 4, role)

    def test_probe_internal_timeout_stays_below_the_container_timeout(self):
        # urllib's timeout is per blocking socket operation: connect, TLS, read.
        for role in ROLES:
            self.assertLess(
                3 * healthcheck.TIMEOUT_S, quadlet_health(role)["Timeout"], role
            )

    def test_a_hung_service_is_still_killed_within_five_minutes(self):
        files = render.render(config())
        for role in ROLES:
            unit = files[f"vigie_test-{role}.container"]
            self.assertIn("\nHealthOnFailure=kill\n", unit, role)
            health = quadlet_health(role)
            # One check already in flight when the hang starts, then every retry.
            worst = health["Timeout"] + health["Retries"] * (
                health["Interval"] + health["Timeout"]
            )
            if role == "pipeline":
                # The heartbeat must first go stale before any check can fail.
                interval = re.search(
                    r"^Environment=VIGIE_PIPELINE_INTERVAL_S=(\d+)$", unit, re.M
                )
                worst += healthcheck.FRESH_FACTOR * int(interval.group(1))
            self.assertLessEqual(worst, 300, role)

    def test_compose_and_quadlet_timings_match(self):
        self.assertEqual(
            compose_health(), {role: quadlet_health(role) for role in ROLES}
        )


class QuadletCompatTests(unittest.TestCase):
    def test_no_memory_key_and_memory_limit_via_podmanargs(self):
        for name, text in render.render(config()).items():
            if not name.endswith(".container"):
                continue
            lines = text.splitlines()
            self.assertFalse([x for x in lines if x.startswith("Memory=")], name)
            args = [x for x in lines if x.startswith("PodmanArgs=")]
            expected = "PodmanArgs=--memory=512m --cpus=1"
            if "pipeline" in name:
                expected += f" --stop-timeout={render.PIPELINE_STOP_TIMEOUT_S}"
            self.assertEqual(args, [expected], name)

    def test_emitted_keys_subset_of_podman_4_9_allowlist(self):
        for updates in ({}, {"monitoring_baseline": "tod"}):
            found = emitted_keys(render.render(config(**updates)))
            for section, keys in found.items():
                self.assertLessEqual(keys, ALLOWED_QUADLET_KEYS_4_9[section], section)


if __name__ == "__main__":
    unittest.main()
