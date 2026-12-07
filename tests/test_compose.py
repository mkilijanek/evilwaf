import json
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROFILES = ["proxy", "tor", "hunt", "headless", "dev"]
TARGET = "https://example.com"


def compose_config():
    env = dict(os.environ, EVILWAF_TARGET=TARGET)
    args = ["docker", "compose", "-f", os.path.join(ROOT, "docker-compose.yml")]
    for profile in PROFILES:
        args += ["--profile", profile]
    out = subprocess.run(
        args + ["config", "--format", "json"],
        check=True, capture_output=True, text=True, env=env, timeout=60,
    ).stdout
    return json.loads(out)["services"]


@unittest.skipUnless(
    shutil.which("docker")
    and subprocess.run(
        ["docker", "compose", "version"], capture_output=True
    ).returncode == 0,
    "docker compose not available",
)
class ComposeStartupContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = compose_config()

    def test_every_service_is_behind_a_profile(self):
        self.assertEqual(
            sorted(self.services),
            ["evilwaf", "evilwaf-dev", "evilwaf-headless", "evilwaf-hunt", "evilwaf-tor"],
        )
        for name, svc in self.services.items():
            with self.subTest(service=name):
                self.assertTrue(svc.get("profiles"))

    def test_commands_are_only_evilwaf_arguments(self):
        # The image ENTRYPOINT already prepends `python3 /app/evilwaf.py`.
        for name, svc in self.services.items():
            command = svc.get("command") or []
            with self.subTest(service=name):
                self.assertNotIn("python3", command)
                self.assertFalse(any(str(c).endswith("evilwaf.py") for c in command))

    def test_proxy_services_pass_the_required_target(self):
        for name, svc in self.services.items():
            if name == "evilwaf-dev":
                continue
            command = svc["command"]
            with self.subTest(service=name):
                self.assertEqual(command[command.index("-t") + 1], TARGET)
                self.assertEqual(command[command.index("--listen-host") + 1], "0.0.0.0")

    def test_mode_flags(self):
        flag = {
            "evilwaf-tor": "--enable-tor",
            "evilwaf-hunt": "--auto-hunt",
            "evilwaf-headless": "--no-tui",
        }
        for name, expected in flag.items():
            with self.subTest(service=name):
                self.assertIn(expected, self.services[name]["command"])

    def test_dev_service_overrides_the_entrypoint(self):
        self.assertEqual(self.services["evilwaf-dev"]["entrypoint"][0], "tail")

    def test_ports_are_published_on_loopback_only(self):
        for name, svc in self.services.items():
            for port in svc["ports"]:
                with self.subTest(service=name):
                    self.assertEqual(port["host_ip"], "127.0.0.1")

    def test_bare_compose_up_starts_nothing(self):
        out = subprocess.run(
            ["docker", "compose", "-f", os.path.join(ROOT, "docker-compose.yml"),
             "config", "--format", "json"],
            check=True, capture_output=True, text=True, timeout=60,
        ).stdout
        self.assertEqual(json.loads(out)["services"], {})


if __name__ == "__main__":
    unittest.main()
