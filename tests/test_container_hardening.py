import json
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
        return handle.read()


class DockerfileHardeningTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read("Dockerfile")
        cls.lines = [ln.strip() for ln in cls.text.splitlines()]

    def test_final_user_is_unprivileged(self):
        users = [ln.split(None, 1)[1] for ln in self.lines if ln.startswith("USER ")]
        self.assertTrue(users, "no USER instruction")
        self.assertNotIn(users[-1], ("root", "0", "0:0"))
        self.assertGreater(
            self.lines.index(f"USER {users[-1]}"),
            max(i for i, ln in enumerate(self.lines) if ln.startswith("RUN ")),
            "USER must come after the last RUN that needs root",
        )

    def test_tor_cookie_auth_is_required_and_listener_is_loopback(self):
        self.assertNotRegex(self.text, r"CookieAuthentication\s+0")
        self.assertIn("CookieAuthentication 1", self.text)
        self.assertIn("ControlPort 127.0.0.1:9051", self.text)
        self.assertNotRegex(self.text, r"ControlPort\s+9051")
        self.assertIn("debian-tor", self.text)

    def test_runtime_dirs_are_owned_by_the_runtime_user(self):
        chown = re.search(r"chown -R (\S+) (.+?)(?: &&|\n)", self.text)
        self.assertIsNotNone(chown)
        self.assertIn("/app", chown.group(2))
        self.assertIn("/tmp/evilwaf_ca", chown.group(2))


@unittest.skipUnless(
    shutil.which("docker")
    and subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0,
    "docker compose not available",
)
class ComposeHardeningTest(unittest.TestCase):
    def test_services_drop_capabilities_and_block_privilege_gain(self):
        out = subprocess.run(
            ["docker", "compose", "-f", os.path.join(ROOT, "docker-compose.yml"),
             "--profile", "proxy", "--profile", "tor", "--profile", "hunt",
             "--profile", "headless", "--profile", "dev", "config", "--format", "json"],
            check=True, capture_output=True, text=True, timeout=60,
        ).stdout
        services = json.loads(out)["services"]
        self.assertTrue(services)
        for name, svc in services.items():
            with self.subTest(service=name):
                self.assertEqual(svc.get("cap_drop"), ["ALL"])
                self.assertIn("no-new-privileges:true", svc.get("security_opt", []))


class SmokeWorkflowTest(unittest.TestCase):
    def test_smoke_workflow_verifies_user_and_torrc(self):
        text = read(".github/workflows/release-image-smoke.yml")
        self.assertIn("evilwaf:smoke -u", text)
        self.assertIn("CookieAuthentication 1", text)


if __name__ == "__main__":
    unittest.main()
