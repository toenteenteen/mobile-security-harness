"""Scope-bound, evidence-backed assessment of three compiled APK manifest flags."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import re
from uuid import uuid4

from .artifact import sha256_file
from .config import ScopeConfig
from .coverage import AssessmentPlan, AssessmentUnit
from .evaluation import AttemptStore, evaluate_manifest_flag
from .evidence import EvidenceContext, EvidenceStore
from .runner import _data_root, _save_plan, report_run
from .static_checks import AAPT2_BUILD_TOOLS_VERSION, AAPT2_VERSION, CHECK_IDS, inspect_manifest_flags


class StaticAssessmentError(RuntimeError):
    pass


_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
MAX_POLICY_BYTES = 64_000


def _read_policy(path: str | Path, config: ScopeConfig) -> tuple[str, dict, str]:
    source = Path(path).resolve()
    try:
        if source.stat().st_size > MAX_POLICY_BYTES:
            raise StaticAssessmentError("Static policy exceeds 64 KiB")
        raw = source.read_bytes()
        text = raw.decode("utf-8")
        policy = json.loads(text)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise StaticAssessmentError(f"Cannot read static policy: {exc}") from exc
    if not isinstance(policy, dict) or policy.get("scope_id") != config.scope_id:
        raise StaticAssessmentError("Static policy scope_id does not match the selected scope")
    artifact_hash = policy.get("artifact_sha256")
    if not isinstance(artifact_hash, str) or not _SHA256.fullmatch(artifact_hash):
        raise StaticAssessmentError("Static policy requires a lowercase artifact SHA-256")
    expectations = policy.get("expectations")
    if not isinstance(expectations, dict) or any(
        key not in CHECK_IDS or type(value) is not bool for key, value in expectations.items()
    ):
        raise StaticAssessmentError("Static policy expectations must map supported flags to booleans")
    return text, policy, hashlib.sha256(raw).hexdigest()


def run_static_assessment(config: ScopeConfig, policy_path: str | Path) -> dict:
    """Assess exact compiled declarations; a ready gate applies only to this plan."""
    if not config.scope_id or not config.authorization or config.authorization.upper() in {"TODO", "PLACEHOLDER", "REVIEW_REQUIRED"}:
        raise StaticAssessmentError("A recorded, non-placeholder scope authorization is required")
    config.validate_package(config.package_id)
    policy_text, policy, policy_sha256 = _read_policy(policy_path, config)
    observation = inspect_manifest_flags(
        config.artifact_path, expectations=policy["expectations"],
        expected_package=config.package_id, include_manifest_dump=True,
    )
    artifact_hash = observation["artifact_sha256"]
    if policy["artifact_sha256"] != artifact_hash or sha256_file(config.artifact_path) != artifact_hash:
        raise StaticAssessmentError("Static policy or selected APK bytes differ from observed signed APK")
    if (observation.get("source_kind") != "STATIC_ARTIFACT"
            or observation.get("package_id") != config.package_id
            or not observation.get("signature_verified")):
        raise StaticAssessmentError("Static collector did not verify a signed APK")
    manifest = observation.get("manifest_dump")
    if not isinstance(manifest, str) or hashlib.sha256(manifest.encode("utf-8")).hexdigest() != observation.get("manifest_dump_sha256"):
        raise StaticAssessmentError("Static collector returned no intact compiled manifest dump")
    collector = observation.get("collector")
    signer = observation.get("signer_sha256")
    if (not isinstance(collector, dict) or collector.get("name") != "aapt2 dump xmltree"
            or collector.get("version") != AAPT2_VERSION
            or collector.get("build_tools") != AAPT2_BUILD_TOOLS_VERSION
            or not isinstance(collector.get("binary_sha256"), str)
            or not _SHA256.fullmatch(collector["binary_sha256"])
            or not isinstance(signer, str) or not _SHA256.fullmatch(signer)):
        raise StaticAssessmentError("Static collector or APK signer provenance is incomplete")
    checks = observation.get("checks")
    if (not isinstance(checks, list) or len(checks) != len(CHECK_IDS)
            or {(item.get("attribute"), item.get("test_id")) for item in checks if isinstance(item, dict)}
            != set(CHECK_IDS.items())):
        raise StaticAssessmentError("Static collector did not return the three expected checks")

    run_id = str(uuid4())
    plan = AssessmentPlan.freeze(
        plan_id=f"static-manifest-{artifact_hash}-{policy_sha256[:12]}", version=1,
        source_snapshot_id=f"ORG-APK-MANIFEST-v1:{policy_sha256}",
        units=(
            AssessmentUnit(
                unit_id=f"{test_id}:{artifact_hash}", test_id=test_id, condition=name,
                artifact_sha256=artifact_hash, package_id=config.package_id,
                source_kind="STATIC_ARTIFACT", dimension="ARTIFACT",
                requirement_ids=(test_id,),
            ) for name, test_id in CHECK_IDS.items()
        ),
    )
    _save_plan(config, run_id, plan)
    evidence = EvidenceStore(config.evidence_root)
    history = AttemptStore(_data_root(config) / "attempts.sqlite")
    outcomes = []
    for name, test_id in CHECK_IDS.items():
        attempt_id = str(uuid4())
        context = EvidenceContext(
            run_id=run_id, attempt_id=attempt_id, test_id=test_id, condition=name,
            artifact_sha256=artifact_hash, package_id=config.package_id,
            device_serial=None, workflow=None, checkpoint=None,
            source_kind="STATIC_ARTIFACT", collector="aapt2 dump xmltree",
            collector_version=collector["version"], collection_scope="manifest_xmltree",
            control_event="STATIC_MANIFEST_CHECK", log_tag="STATIC_MANIFEST",
            capture_started=True, capture_complete=True, identity_verified=True,
            artifact_signer_sha256=signer, artifact_target_sdk=observation.get("target_sdk"),
            collector_binary_sha256=collector["binary_sha256"],
            policy_sha256=policy_sha256, policy_scope_id=config.scope_id,
            signed_apk_verified=True,
        )
        manifest_record = evidence.capture_text(context, manifest)
        policy_record = evidence.capture_text(replace(context, collection_scope="static_policy"), policy_text)
        evaluation = evaluate_manifest_flag(
            evidence, manifest_record.evidence_id, policy_record.evidence_id, context,
        )
        history.record(context, evaluation)
        outcomes.append({
            "attribute": name, "test_id": test_id, "attempt_id": attempt_id,
            "execution_state": evaluation.execution_state, "verdict": evaluation.verdict,
            "reason": evaluation.reason,
            "manifest_evidence_id": manifest_record.evidence_id,
            "policy_evidence_id": policy_record.evidence_id,
        })
    report = report_run(config, run_id)
    return {
        "run_id": run_id, "source_kind": "STATIC_ARTIFACT", "dimension": "ARTIFACT",
        "artifact_sha256": artifact_hash, "package_id": config.package_id,
        "policy_sha256": policy_sha256, "attempts": outcomes, "report": report,
        "gate_scope": "THREE_COMPILED_MANIFEST_FLAGS_ONLY",
        "masvs_control_verdict": None, "compliance_signoff": "NOT_ASSESSED",
    }
