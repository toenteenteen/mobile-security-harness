"""The public retention command previews before explicit content retirement."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from harness.evidence import EvidenceContext, EvidenceStore


class RetentionCLITests(unittest.TestCase):
    def test_preview_is_read_only_and_apply_preserves_metadata(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            evidence = EvidenceStore(root / "evidence")
            context = EvidenceContext(
                run_id="fixture-run", attempt_id="fixture-attempt",
                test_id="ORG-LAB-LOG-001", condition="secure",
                artifact_sha256=hashlib.sha256(b"fixture-apk").hexdigest(),
                package_id="com.example.harnesslab", device_serial="fixture-device",
                workflow="secure_log_control", checkpoint="after_action",
                capture_started=True, capture_complete=True,
                workflow_complete=True, identity_verified=True,
            )
            derivative = evidence.capture_text(
                context, "I HarnessLab: attempt_id=fixture-attempt SECURE_ACTION_DONE\n"
            )
            original = evidence.load(derivative.derivative_of)
            old_time = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
            for record in (original, derivative):
                path = evidence.root / "metadata" / f"{record.evidence_id}.json"
                metadata = json.loads(path.read_text(encoding="utf-8"))
                metadata["captured_at"] = old_time
                path.write_text(json.dumps(metadata), encoding="utf-8")
            workflow = root / "workflow.json"
            workflow.write_text("{}", encoding="utf-8")
            config = root / "config.json"
            config.write_text(json.dumps({
                "scope_id": "synthetic-retention", "authorization": "fixture",
                "artifact_path": str(root / "unavailable.apk"),
                "package_id": context.package_id, "build_variant": "LAB",
                "device_serial": context.device_serial,
                "allowed_packages": [context.package_id], "allowed_hosts": [],
                "workflow_path": str(workflow), "evidence_root": str(evidence.root),
            }), encoding="utf-8")
            project_root = Path(__file__).resolve().parent.parent
            env = dict(os.environ)
            env["PYTHONPYCACHEPREFIX"] = str(root / "pycache")

            def cli(*args: str) -> dict:
                completed = subprocess.run(
                    [sys.executable, "-m", "harness", "evidence", "retention",
                     "--config", str(config), "--older-than-days", "1", *args],
                    cwd=project_root, env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                return json.loads(completed.stdout)

            preview = cli()
            self.assertFalse(preview["applied"])
            self.assertEqual(preview["candidate_count"], 2)
            self.assertTrue((evidence.root / original.relative_path).exists())
            self.assertTrue((evidence.root / derivative.relative_path).exists())

            applied = cli("--apply")
            self.assertTrue(applied["applied"])
            self.assertEqual(applied["retired_now"], 2)
            self.assertFalse((evidence.root / original.relative_path).exists())
            self.assertFalse((evidence.root / derivative.relative_path).exists())
            self.assertEqual(evidence.load(derivative.evidence_id).context, context)
            self.assertTrue((evidence.root / "metadata" / f"{derivative.evidence_id}.retired.json").exists())


if __name__ == "__main__":
    unittest.main()
