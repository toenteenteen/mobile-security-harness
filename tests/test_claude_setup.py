"""Mock-only contracts for the Mac Claude MCP registration wrappers."""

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


ROOT = Path(__file__).resolve().parents[1]


def bash_path(path: Path) -> str:
    """Translate the Windows workspace path for this host's WSL bash."""
    resolved = path.resolve()
    if os.name == "nt":
        drive = resolved.drive[0].lower()
        return f"/mnt/{drive}/{resolved.as_posix().split(':', 1)[1].lstrip('/')}"
    return str(resolved)


def write_shell(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode("utf-8"))
    path.chmod(0o755)


@unittest.skipUnless(shutil.which("bash"), "Bash is required for the Mac setup contract")
class ClaudeSetupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(dir=ROOT.parent)
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.repo = base / "fixture-repo"
        self.private = base / "private scope"
        self.repo.mkdir()
        self.private.mkdir()
        for name in ("setup-macos.sh", "serve-macos.sh"):
            dest = self.repo / "integrations" / "claude" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / "integrations" / "claude" / name, dest)
        harness_dir = self.repo / "harness"
        harness_dir.mkdir()
        (harness_dir / "__init__.py").write_bytes(b"")
        for name in ("config", "api_checks", "artifact", "evidence",
                     "appium_adapter", "mobix_adapter"):
            shutil.copyfile(ROOT / "harness" / f"{name}.py", harness_dir / f"{name}.py")
        interpreter = "python3" if os.name == "nt" else shlex.quote(sys.executable)
        write_shell(self.repo / ".venv" / "bin" / "python",
                    "#!/bin/sh\n"
                    "if [ -n \"${ANTHROPIC_AUTH_TOKEN:-}\" ] || "
                    "[ -n \"${ANTHROPIC_API_KEY:-}\" ] || "
                    "[ -n \"${ZAI_API_KEY:-}\" ]; then exit 91; fi\n"
                    f"exec {interpreter} \"$@\"\n")

        self.preflight_args = base / "preflight-args.txt"
        write_shell(
            self.repo / "integrations" / "codex" / "setup-macos.sh",
            "#!/bin/bash\n"
            "if env | grep -E '^(ANTHROPIC_AUTH_TOKEN|ANTHROPIC_API_KEY|ZAI_API_KEY)='; then exit 9; fi\n"
            f"printf '%s\\n' \"$@\" > {shlex.quote(bash_path(self.preflight_args))}\n"
            "printf 'scope_valid=true device_state=UNAVAILABLE evidence_root=mock\\n'\n",
        )
        self.served_args = base / "served-args.txt"
        self.jadx_observed = base / "jadx-observed.txt"
        write_shell(
            self.repo / "integrations" / "codex" / "serve-macos.sh",
            "#!/bin/bash\n"
            "if env | grep -E '^(ANTHROPIC_|ZAI_|HARNESS_TEST_SECRET=)'; then exit 9; fi\n"
            f"printf '%s\\n' \"$@\" > {shlex.quote(bash_path(self.served_args))}\n"
            f"type -P jadx > {shlex.quote(bash_path(self.jadx_observed))} || true\n"
            "printf 'clean environment\\n'\n",
        )
        self.claude_args = base / "claude-args.txt"
        self.claude_marker = base / "claude-registered"
        self.fake_bin = base / "fake-bin"
        self.tool_bin = base / "tool-bin"
        write_shell(self.tool_bin / "jadx", "#!/bin/sh\nprintf 'mock jadx\\n'\n")
        write_shell(
            self.fake_bin / "claude",
            "#!/bin/bash\n"
            "case \"$1 $2\" in\n"
            f"  'mcp get') test -f {shlex.quote(bash_path(self.claude_marker))} ;;\n"
            f"  'mcp add') printf '%s\\n' \"$@\" > {shlex.quote(bash_path(self.claude_args))}; "
            f"touch {shlex.quote(bash_path(self.claude_marker))} ;;\n"
            "  'mcp list') printf 'mobile-harness: Connected\\n' ;;\n"
            "  *) exit 2 ;;\n"
            "esac\n",
        )
        self.sdk = base / "sdk"
        self.jdk = base / "jdk"
        self.sdk.mkdir()
        self.jdk.mkdir()
        self.apk = self.private / "mock-lab.apk"
        self.apk.write_bytes(b"mock apk bytes, never installed")
        workflow = self.private / "workflow.json"
        workflow.write_text("{}", encoding="utf-8")
        self.scope = self.private / "scope.json"
        self.scope.write_text(
            json.dumps({
                "scope_id": "claude-mock-lab",
                "authorization": "Mock-only local test fixture",
                "artifact_path": bash_path(self.apk),
                "package_id": "com.example.harnesslab",
                "build_variant": "LAB",
                "device_serial": "emulator-5554",
                "allowed_packages": ["com.example.harnesslab"],
                "allowed_hosts": ["lab.example.invalid"],
                "workflow_path": bash_path(workflow),
                "evidence_root": bash_path(self.private / "evidence"),
            }),
            encoding="utf-8",
        )

    def run_setup(self, *args: str, key: str = "",
                  with_claude: bool = True,
                  with_jadx: bool = False) -> subprocess.CompletedProcess[str]:
        script = bash_path(self.repo / "integrations" / "claude" / "setup-macos.sh")
        path = "/usr/bin:/bin:/usr/sbin:/sbin"
        if with_claude:
            path = f"{bash_path(self.fake_bin)}:{path}"
        if with_jadx:
            path = f"{bash_path(self.tool_bin)}:{path}"
        command = (
            f"export JAVA_HOME={shlex.quote(bash_path(self.jdk))}; "
            f"export PATH={shlex.quote(path)}; "
            f"export ANTHROPIC_AUTH_TOKEN={shlex.quote(key)}; "
            f"bash {shlex.quote(script)} "
            + " ".join(shlex.quote(item) for item in args)
        )
        return subprocess.run(["bash", "-c", command], cwd=ROOT,
                              capture_output=True, text=True, timeout=30, check=False)

    def api_plan(self) -> Path:
        plan = self.private / "api-plan.json"
        plan.write_text(json.dumps({
            "schema_version": 1,
            "scope_id": "claude-mock-lab",
            "artifact_sha256": hashlib.sha256(self.apk.read_bytes()).hexdigest(),
            "base_url": "https://lab.example.invalid",
            "cases": [{"id": "health", "method": "GET", "path": "/health",
                       "expect_status": 200}],
        }), encoding="utf-8")
        return plan

    def test_check_only_uses_scoped_preflight_without_claude_registration(self) -> None:
        result = self.run_setup("--scope", bash_path(self.scope),
                                "--sdk-root", bash_path(self.sdk),
                                "--static-only", "--check-only", with_claude=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("device_state=UNAVAILABLE", result.stdout)
        self.assertIn("Claude registration skipped", result.stdout)
        self.assertFalse(self.claude_args.exists())
        args = self.preflight_args.read_text(encoding="utf-8").splitlines()
        self.assertEqual(args[:2], ["--scope", bash_path(self.scope)])
        self.assertIn("--check-only", args)
        self.assertIn("--static-only", args)

    def test_synthetic_setup_defaults_to_private_artifacts(self) -> None:
        result = self.run_setup("--synthetic-lab", "--device-serial", "emulator-5554",
                                "--private-root", bash_path(self.private),
                                "--sdk-root", bash_path(self.sdk),
                                "--install-synthetic", "--check-only", with_claude=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.preflight_args.read_text(encoding="utf-8").splitlines()
        self.assertIn("--install-synthetic", args)
        self.assertEqual(args[args.index("--synthetic-artifact-dir") + 1],
                         bash_path(self.private / "artifacts"))
        self.assertFalse(self.claude_args.exists())

    def test_registration_pins_scope_and_apk_without_provider_key(self) -> None:
        secret = "zai-canary-never-in-registration"
        result = self.run_setup("--scope", bash_path(self.scope),
                                "--sdk-root", bash_path(self.sdk),
                                "--static-only", key=secret)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("claude_mcp_registered=mobile-harness", result.stdout)
        args = self.claude_args.read_text(encoding="utf-8").splitlines()
        self.assertEqual(args[:8], ["mcp", "add", "--scope", "local",
                                     "--transport", "stdio", "mobile-harness", "--"])
        self.assertEqual(args[8], "/bin/bash")
        self.assertTrue(args[9].endswith("/integrations/claude/serve-macos.sh"))
        self.assertEqual(args[-2], hashlib.sha256(self.scope.read_bytes()).hexdigest())
        self.assertEqual(args[-1], hashlib.sha256(self.apk.read_bytes()).hexdigest())
        self.assertNotIn(secret, self.claude_args.read_text(encoding="utf-8"))

        repeat = self.run_setup("--scope", bash_path(self.scope),
                                "--sdk-root", bash_path(self.sdk), "--static-only")
        self.assertEqual(repeat.returncode, 2)
        self.assertIn("already exists", repeat.stderr)

    def test_serve_wrapper_drops_model_and_other_unlisted_environment(self) -> None:
        script = bash_path(self.repo / "integrations" / "claude" / "serve-macos.sh")
        command = (
            "export ANTHROPIC_AUTH_TOKEN=zai-canary ZAI_API_KEY=zai-canary "
            "HARNESS_TEST_SECRET=zai-canary; "
            f"bash {shlex.quote(script)} --offline"
        )
        result = subprocess.run(["bash", "-c", command], capture_output=True,
                                text=True, timeout=15, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("clean environment", result.stdout)
        self.assertEqual(self.served_args.read_text(encoding="utf-8").strip(), "--offline")

    def test_scope_env_reference_unavailable_to_clean_launcher_is_rejected(self) -> None:
        scope = json.loads(self.scope.read_text(encoding="utf-8"))
        scope["artifact_path"] = "env:APK_PATH"
        self.scope.write_text(json.dumps(scope), encoding="utf-8")
        result = self.run_setup("--scope", bash_path(self.scope),
                                "--sdk-root", bash_path(self.sdk),
                                "--static-only", "--check-only", with_claude=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("unavailable to the clean MCP launcher", result.stderr)
        self.assertFalse(self.claude_args.exists())

    def test_offline_smoke_rejects_scoped_options(self) -> None:
        result = self.run_setup("--offline-smoke", "--sdk-root", bash_path(self.sdk))
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.preflight_args.exists())

    def test_optional_tool_bindings_are_validated_and_forwarded(self) -> None:
        plan = self.api_plan()
        msrf = self.private / "msrf"
        write_shell(msrf, "#!/bin/sh\nprintf 'mock msrf\\n'\n")
        mobix = self.private / "mobix-checkout"
        (mobix / "scripts").mkdir(parents=True)
        (mobix / "scripts" / "mpfeed.py").write_text("# mock, never executed\n", encoding="utf-8")
        capture_root = self.private / "captures"
        capture_root.mkdir()
        capture = capture_root / "test.mitm"
        capture.write_bytes(b"mock flow, never parsed")
        mobix_python = self.private / "mobix-python"
        write_shell(mobix_python, "#!/bin/sh\nprintf 'mock python\\n'\n")
        result = self.run_setup(
            "--scope", bash_path(self.scope), "--sdk-root", bash_path(self.sdk),
            "--static-only", "--api-plan", bash_path(plan),
            "--msrf-executable", bash_path(msrf),
            "--mobix-root", bash_path(mobix),
            "--mobix-flow", bash_path(capture),
            "--mobix-input-root", bash_path(capture_root),
            "--mobix-python", bash_path(mobix_python),
            "--appium-url", "http://127.0.0.1:4725",
            with_jadx=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.claude_args.read_text(encoding="utf-8").splitlines()
        for name, value in (
            ("--api-plan", bash_path(plan)),
            ("--msrf-executable", bash_path(msrf)),
            ("--mobix-root", bash_path(mobix)),
            ("--mobix-flow", bash_path(capture)),
            ("--mobix-input-root", bash_path(capture_root)),
            ("--mobix-python", bash_path(mobix_python)),
            ("--appium-url", "http://127.0.0.1:4725"),
        ):
            self.assertEqual(args[args.index(name) + 1], value)
        self.assertEqual(args[args.index("--claude-jadx-path") + 1],
                         bash_path(self.tool_bin / "jadx"))
        self.assertEqual(args[args.index("--claude-jadx-sha256") + 1],
                         hashlib.sha256((self.tool_bin / "jadx").read_bytes()).hexdigest())
        self.assertEqual(args[args.index("--claude-api-plan-path") + 1], bash_path(plan))
        self.assertEqual(args[args.index("--claude-api-plan-sha256") + 1],
                         hashlib.sha256(plan.read_bytes()).hexdigest())
        self.assertNotIn("key", " ".join(args).lower())

    def test_clean_launcher_rejects_changed_api_plan_without_exposing_model_key(self) -> None:
        plan = self.api_plan()
        script = bash_path(self.repo / "integrations" / "claude" / "serve-macos.sh")
        digest = hashlib.sha256(plan.read_bytes()).hexdigest()
        args = ["scope", "sdk", "jdk", "serial", "evidence", "a" * 64, "b" * 64,
                "--claude-api-plan-path", bash_path(plan),
                "--claude-api-plan-sha256", digest, "--api-plan", bash_path(plan)]
        command = ("export ANTHROPIC_AUTH_TOKEN=zai-canary; bash " + shlex.quote(script)
                   + " " + " ".join(shlex.quote(arg) for arg in args))
        served = subprocess.run(["bash", "-c", command], capture_output=True,
                                text=True, timeout=15, check=False)
        self.assertEqual(served.returncode, 0, served.stderr)
        self.assertNotIn("--claude-api-plan-path", self.served_args.read_text(encoding="utf-8"))
        self.assertIn("--api-plan", self.served_args.read_text(encoding="utf-8"))
        plan.write_text(plan.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        changed = subprocess.run(["bash", "-c", command], capture_output=True,
                                 text=True, timeout=15, check=False)
        self.assertEqual(changed.returncode, 2)
        self.assertIn("API plan changed", changed.stderr)

    def test_credentialed_api_plan_is_rejected_without_config_change(self) -> None:
        plan = self.api_plan()
        data = json.loads(plan.read_text(encoding="utf-8"))
        data["cases"][0]["headers"] = {"Authorization": {"env": "TEST_TOKEN", "prefix": "Bearer "}}
        plan.write_text(json.dumps(data), encoding="utf-8")
        result = self.run_setup("--scope", bash_path(self.scope),
                                "--sdk-root", bash_path(self.sdk), "--static-only",
                                "--api-plan", bash_path(plan), "--check-only",
                                with_claude=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("credential-free", result.stderr)
        self.assertFalse(self.claude_args.exists())

    def test_invalid_optional_binding_is_rejected_before_registration(self) -> None:
        outside_appium = self.run_setup("--scope", bash_path(self.scope),
                                        "--sdk-root", bash_path(self.sdk),
                                        "--static-only", "--appium-url",
                                        "http://example.com:4723", "--check-only",
                                        with_claude=False)
        self.assertEqual(outside_appium.returncode, 2)
        self.assertIn("loopback HTTP", outside_appium.stderr)
        incomplete_mobix = self.run_setup("--scope", bash_path(self.scope),
                                          "--sdk-root", bash_path(self.sdk),
                                          "--static-only", "--mobix-root",
                                          bash_path(self.private), "--check-only",
                                          with_claude=False)
        self.assertEqual(incomplete_mobix.returncode, 2)
        self.assertIn("Mobix needs", incomplete_mobix.stderr)
        self.assertFalse(self.claude_args.exists())

    def test_msrf_requires_jadx_and_clean_launcher_pins_custom_jadx(self) -> None:
        msrf = self.private / "msrf"
        write_shell(msrf, "#!/bin/sh\nprintf 'mock msrf\\n'\n")
        common = ("--scope", bash_path(self.scope), "--sdk-root", bash_path(self.sdk),
                  "--static-only", "--msrf-executable", bash_path(msrf), "--check-only")
        missing = self.run_setup(*common, with_claude=False)
        self.assertEqual(missing.returncode, 2)
        self.assertIn("needs an executable jadx", missing.stderr)
        valid = self.run_setup(*common, with_claude=False, with_jadx=True)
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertFalse(self.claude_args.exists())

        script = bash_path(self.repo / "integrations" / "claude" / "serve-macos.sh")
        jadx = bash_path(self.tool_bin / "jadx")
        digest = hashlib.sha256((self.tool_bin / "jadx").read_bytes()).hexdigest()
        args = ["scope", "sdk", "jdk", "serial", "evidence", "a" * 64, "b" * 64,
                "--claude-jadx-path", jadx, "--claude-jadx-sha256", digest,
                "--msrf-executable", bash_path(msrf)]
        command = ("export ANTHROPIC_AUTH_TOKEN=zai-canary; bash " + shlex.quote(script)
                   + " " + " ".join(shlex.quote(arg) for arg in args))
        served = subprocess.run(["bash", "-c", command], capture_output=True,
                                text=True, timeout=15, check=False)
        self.assertEqual(served.returncode, 0, served.stderr)
        self.assertEqual(self.jadx_observed.read_text(encoding="utf-8").strip(), jadx)
        self.assertNotIn("--claude-jadx-path", self.served_args.read_text(encoding="utf-8"))
        self.assertIn("--msrf-executable", self.served_args.read_text(encoding="utf-8"))
        (self.tool_bin / "jadx").write_text("#!/bin/sh\nexit 9\n", encoding="utf-8")
        changed = subprocess.run(["bash", "-c", command], capture_output=True,
                                 text=True, timeout=15, check=False)
        self.assertEqual(changed.returncode, 2)
        self.assertIn("jadx changed", changed.stderr)


if __name__ == "__main__":
    unittest.main()
