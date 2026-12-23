"""Local, provider-free checks for the macOS Z.ai Claude launcher."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "integrations" / "claude" / "run-zai-macos.sh"


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires POSIX bash")
class ZaiLauncherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        self.mock_cli = bin_dir / "claude"
        self.mock_cli.write_text(
            """#!/usr/bin/env python3
import hashlib
import json
import os
import sys

auth = os.environ.get("ANTHROPIC_AUTH_TOKEN", "")
print(json.dumps({
    "argv": sys.argv[1:],
    "base_url": os.environ.get("ANTHROPIC_BASE_URL"),
    "haiku": os.environ.get("ANTHROPIC_DEFAULT_HAIKU_MODEL"),
    "sonnet": os.environ.get("ANTHROPIC_DEFAULT_SONNET_MODEL"),
    "opus": os.environ.get("ANTHROPIC_DEFAULT_OPUS_MODEL"),
    "allowlist": os.environ.get("CLAUDE_CODE_MCP_ALLOWLIST_ENV"),
    "auth_digest": hashlib.sha256(auth.encode()).hexdigest(),
    "zai_key_present": "ZAI_API_KEY" in os.environ,
    "anthropic_api_key_present": "ANTHROPIC_API_KEY" in os.environ,
    "oauth_token_present": "CLAUDE_CODE_OAUTH_TOKEN" in os.environ,
    "oauth_refresh_present": "CLAUDE_CODE_OAUTH_REFRESH_TOKEN" in os.environ,
    "oauth_scopes_present": "CLAUDE_CODE_OAUTH_SCOPES" in os.environ,
    "bedrock_present": "CLAUDE_CODE_USE_BEDROCK" in os.environ,
}))
""",
            encoding="utf-8",
        )
        self.mock_cli.chmod(0o755)
        self.env = os.environ.copy()
        for name in list(self.env):
            if name.startswith(("ZAI_", "ANTHROPIC_", "CLAUDE_CODE_")) or name in {
                "CLAUDE_CONFIG_DIR", "HARNESS_PYTHON"
            }:
                self.env.pop(name)
        self.env.update(
            HOME=str(self.home),
            HARNESS_PYTHON=sys.executable,
            PATH=str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
        )

    def run_launcher(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(LAUNCHER), *args],
            cwd=ROOT,
            env=env or self.env,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )

    def test_check_only_needs_no_key_and_does_not_launch_claude(self) -> None:
        result = self.run_launcher("--check-only")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("key=NOT_CHECKED network=NOT_USED", result.stdout)
        self.assertIn("haiku=glm-5.3-flash[1m]", result.stdout)
        self.assertIn("sonnet=glm-5.4[1m]", result.stdout)
        self.assertIn("opus=glm-5.4[1m]", result.stdout)
        self.assertNotIn("auth_digest", result.stdout)
        self.assertFalse((self.home / ".claude").exists())

    def test_launch_routes_zai_without_exposing_key_in_arguments_or_output(self) -> None:
        secret = "test-only-" + uuid.uuid4().hex
        env = self.env.copy()
        env.update(
            ZAI_API_KEY=secret,
            ANTHROPIC_API_KEY="prior-anthropic-credential",
            CLAUDE_CODE_OAUTH_TOKEN="prior-oauth-token",
            CLAUDE_CODE_OAUTH_REFRESH_TOKEN="prior-refresh-token",
            CLAUDE_CODE_OAUTH_SCOPES="prior-scopes",
            CLAUDE_CODE_USE_BEDROCK="1",
        )
        result = self.run_launcher(env=env)
        self.assertEqual(0, result.returncode, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(["--model", "opus"], report["argv"])
        self.assertEqual("https://api.z.ai/api/anthropic", report["base_url"])
        self.assertEqual("glm-5.3-flash[1m]", report["haiku"])
        self.assertEqual("glm-5.4[1m]", report["sonnet"])
        self.assertEqual("glm-5.4[1m]", report["opus"])
        self.assertEqual("1", report["allowlist"])
        self.assertEqual(hashlib.sha256(secret.encode()).hexdigest(), report["auth_digest"])
        for field in (
            "zai_key_present", "anthropic_api_key_present", "oauth_token_present",
            "oauth_refresh_present", "oauth_scopes_present", "bedrock_present",
        ):
            self.assertFalse(report[field], field)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertNotIn(secret, self.mock_cli.read_text(encoding="utf-8"))
        self.assertFalse((self.home / ".claude").exists())

    def test_settings_probe_does_not_inherit_provider_credentials(self) -> None:
        probe = self.root / "python-probe"
        probe.write_text(
            "#!/bin/sh\n"
            "for name in ZAI_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN; do\n"
            "  eval 'value=${'\"$name\"'-}'\n"
            "  if [ -n \"$value\" ]; then exit 91; fi\n"
            "done\n"
            f"exec {shlex.quote(sys.executable)} \"$@\"\n",
            encoding="utf-8",
        )
        probe.chmod(0o755)
        env = self.env.copy()
        env.update(HARNESS_PYTHON=str(probe), ZAI_API_KEY="zai-canary",
                   ANTHROPIC_AUTH_TOKEN="old-canary",
                   ANTHROPIC_API_KEY="old-canary",
                   CLAUDE_CODE_OAUTH_TOKEN="old-canary")
        result = self.run_launcher("--check-only", env=env)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("zai_launcher=CHECK_OK", result.stdout)

    def test_settings_env_and_top_level_model_overrides_fail_without_values(self) -> None:
        settings_dir = self.home / ".claude"
        settings_dir.mkdir()
        settings = settings_dir / "settings.json"
        marker = "do-not-print-" + uuid.uuid4().hex
        settings.write_text(
            json.dumps({"env": {"ANTHROPIC_AUTH_TOKEN": marker}, "model": "opus"}),
            encoding="utf-8",
        )
        result = self.run_launcher("--check-only")
        self.assertNotEqual(0, result.returncode, (result.stdout, result.stderr, str(settings)))
        self.assertIn("ANTHROPIC_AUTH_TOKEN", result.stderr)
        self.assertIn("model", result.stderr)
        self.assertNotIn(marker, result.stdout + result.stderr)
        self.assertNotIn("auth_digest", result.stdout)

    def test_plain_model_override_and_invalid_identifier(self) -> None:
        env = self.env.copy()
        env["ZAI_HAIKU_MODEL"] = "glm-custom[1m]"
        result = self.run_launcher("--check-only", env=env)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("haiku=glm-custom[1m]", result.stdout)
        env["ZAI_HAIKU_MODEL"] = "glm-custom/unsafe"
        bad = self.run_launcher("--check-only", env=env)
        self.assertNotEqual(0, bad.returncode)
        self.assertIn("plain model identifiers", bad.stderr)


if __name__ == "__main__":
    unittest.main()
