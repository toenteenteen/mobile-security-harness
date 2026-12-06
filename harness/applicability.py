"""Versioned, review-pending lab applicability links over a pinned OWASP catalog.

This module plans questions and explicit partial links. It never loads an APK,
device, run result, or evidence record, and it cannot issue assessment verdicts.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any

from .catalog import CatalogReport, sync_catalog


SCHEMA_VERSION = 1
MAX_PLAN_BYTES = 128_000
MAX_SOURCE_CONTEXT_BYTES = 1_000_000
REVIEW_STATES = {"UNREVIEWED", "PROPOSED", "ACCEPTED", "REJECTED"}
OBLIGATION_KINDS = {"control", "weakness", "mastg_test", "mastg_legacy_test"}
_KIND_SOURCE = {
    "category": "owasp_masvs_cyclonedx", "control": "owasp_masvs_cyclonedx",
    "weakness": "owasp_maswe_yaml", "mastg_test": "owasp_mastg_metadata",
    "mastg_legacy_test": "owasp_mastg_metadata", "profile": "owasp_mastg_metadata",
}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_ID = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{2,100}$")
_CONTEXT_FIELDS = {
    "artifact_sha256", "package_id", "attempt_id", "capture_started",
    "capture_complete", "workflow_complete", "identity_verified",
}


class ApplicabilityError(ValueError):
    """The plan cannot be linked safely to the selected catalog or lab."""


@dataclass(frozen=True)
class ApplicabilityPlan:
    plan_id: str
    version: int
    plan_sha256: str
    scope: dict[str, Any]
    catalog_sources: tuple[dict[str, str], ...]
    features: tuple[dict[str, Any], ...]
    questions: tuple[dict[str, Any], ...]
    local_tests: tuple[dict[str, Any], ...]
    evidence: tuple[dict[str, Any], ...]
    mappings: tuple[dict[str, Any], ...]


def _object(value: Any, location: str, required: set[str], optional: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ApplicabilityError(f"{location} must be an object")
    allowed = required | (optional or set())
    missing = required - value.keys()
    unknown = value.keys() - allowed
    if missing or unknown:
        raise ApplicabilityError(f"{location} has missing {sorted(missing)} or unknown {sorted(unknown)} fields")
    return value


def _text(value: Any, location: str, *, limit: int = 1000) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ApplicabilityError(f"{location} must be a nonempty string of at most {limit} characters")
    return value.strip()


def _identifier(value: Any, location: str) -> str:
    value = _text(value, location, limit=100)
    if not _ID.fullmatch(value):
        raise ApplicabilityError(f"{location} has invalid identifier syntax")
    return value


def _review(row: dict[str, Any], location: str) -> None:
    if row.get("review_state") not in REVIEW_STATES:
        raise ApplicabilityError(f"{location}.review_state is invalid")


def _string_list(value: Any, location: str, *, nonempty: bool = True) -> tuple[str, ...]:
    if not isinstance(value, list) or (nonempty and not value):
        raise ApplicabilityError(f"{location} must be a nonempty list")
    values = tuple(_text(item, f"{location}[]", limit=100) for item in value)
    if len(values) != len(set(values)):
        raise ApplicabilityError(f"{location} contains duplicate references")
    return values


def _rows(root: dict[str, Any], name: str, identifier_key: str) -> tuple[dict[str, Any], ...]:
    value = root.get(name)
    if not isinstance(value, list) or not value:
        raise ApplicabilityError(f"{name} must be a nonempty list")
    ids: set[str] = set()
    rows: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise ApplicabilityError(f"{name}[{index}] must be an object")
        identifier = _identifier(item.get(identifier_key), f"{name}[{index}].{identifier_key}")
        if identifier in ids:
            raise ApplicabilityError(f"Duplicate {name} identifier {identifier}")
        ids.add(identifier)
        rows.append(item)
    return tuple(rows)


def _catalog_pins(raw: Any, catalog: CatalogReport) -> tuple[dict[str, str], ...]:
    if not isinstance(raw, list) or len(raw) != len(catalog.sources):
        raise ApplicabilityError("catalog_sources must pin every imported source")
    expected = {
        source.kind: {
            "kind": source.kind, "version": source.version,
            "commit": source.commit, "snapshot_sha256": source.snapshot_sha256,
        }
        for source in catalog.sources
    }
    pinned: dict[str, dict[str, str]] = {}
    for index, item in enumerate(raw):
        row = _object(item, f"catalog_sources[{index}]",
                      {"kind", "version", "commit", "snapshot_sha256"})
        kind = row["kind"]
        if kind in pinned or expected.get(kind) != row:
            raise ApplicabilityError("catalog source pin is duplicate or differs from selected snapshot")
        pinned[kind] = row
    if set(pinned) != set(expected):
        raise ApplicabilityError("catalog source pins are incomplete")
    return tuple(pinned[kind] for kind in sorted(pinned))


def _source_context(path: Path, row: dict[str, Any], location: str) -> None:
    relative = _text(row.get("path"), f"{location}.path", limit=300)
    expected = row.get("sha256")
    if not isinstance(expected, str) or not _SHA256.fullmatch(expected):
        raise ApplicabilityError(f"{location}.sha256 must be lowercase SHA-256")
    root = path.resolve().parent.parent
    source = (root / relative).resolve()
    if not source.is_relative_to(root) or source.is_symlink() or not source.is_file():
        raise ApplicabilityError(f"{location} source context must be a regular project file")
    if source.stat().st_size > MAX_SOURCE_CONTEXT_BYTES:
        raise ApplicabilityError(f"{location} source context exceeds size limit")
    if sha256(source.read_bytes()).hexdigest() != expected:
        raise ApplicabilityError(f"{location} source context SHA-256 differs from plan")


def _validate_evidence(path: Path, rows: tuple[dict[str, Any], ...], local_test_ids: set[str]) -> None:
    for index, row in enumerate(rows):
        location = f"evidence[{index}]"
        kind = row.get("kind")
        if kind == "SOURCE_CONTEXT":
            _object(row, location, {"evidence_ref_id", "kind", "path", "sha256", "review_state", "note"})
            _source_context(path, row, location)
        elif kind == "RUNTIME_EVIDENCE_REQUIRED":
            _object(row, location, {"evidence_ref_id", "kind", "test_id", "required_context", "review_state", "note"})
            if row["test_id"] not in local_test_ids:
                raise ApplicabilityError(f"{location} references an unregistered local test")
            fields = _string_list(row["required_context"], f"{location}.required_context")
            if not set(fields).issubset(_CONTEXT_FIELDS):
                raise ApplicabilityError(f"{location} names an unsupported evidence context field")
            if not {"attempt_id", "capture_complete", "workflow_complete", "identity_verified"}.issubset(fields):
                raise ApplicabilityError(f"{location} omits essential evidence context checks")
        else:
            raise ApplicabilityError(f"{location}.kind is unsupported")
        _text(row["note"], f"{location}.note")
        _review(row, location)


def _validate_local_tests(rows: tuple[dict[str, Any], ...]) -> None:
    # Import constants only; this does not start a device or inspect an APK.
    from .runner import LAB_CASES, LAB_TEST_ID

    for index, row in enumerate(rows):
        location = f"local_tests[{index}]"
        _object(row, location, {"test_id", "cases", "review_state"})
        if row["test_id"] != LAB_TEST_ID:
            raise ApplicabilityError(f"{location} is not a registered lab test")
        cases = row["cases"]
        if not isinstance(cases, list) or not cases:
            raise ApplicabilityError(f"{location}.cases must be nonempty")
        seen: set[str] = set()
        for case in cases:
            item = _object(case, f"{location}.cases[]", {"condition", "workflow", "checkpoint"})
            condition = item["condition"]
            if condition in seen or LAB_CASES.get(condition) != item["workflow"] or item["checkpoint"] != "after_action":
                raise ApplicabilityError(f"{location} case differs from the registered lab workflow")
            seen.add(condition)
        _review(row, location)


def load_applicability_plan(path: str | Path, catalog: CatalogReport) -> ApplicabilityPlan:
    """Validate a local synthetic-lab plan against exact catalog source pins."""
    path = Path(path)
    if not path.is_file() or path.stat().st_size > MAX_PLAN_BYTES:
        raise ApplicabilityError("Applicability plan is absent or exceeds the size limit")
    data = path.read_bytes()
    try:
        raw = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApplicabilityError("Applicability plan is not valid JSON") from exc
    root = _object(raw, "plan", {"schema_version", "plan_id", "plan_version", "scope",
                                 "catalog_sources", "features", "questions", "local_tests",
                                 "evidence", "mappings"})
    if type(root["schema_version"]) is not int or root["schema_version"] != SCHEMA_VERSION:
        raise ApplicabilityError("Unsupported applicability schema version")
    if type(root["plan_version"]) is not int or root["plan_version"] < 1:
        raise ApplicabilityError("plan_version must be a positive integer")
    plan_id = _identifier(root["plan_id"], "plan_id")
    scope = _object(root["scope"], "scope", {"kind", "package_id", "artifact_sha256", "feature_inventory"})
    from .runner import LAB_PACKAGE
    if scope["kind"] != "SYNTHETIC_LAB" or scope["package_id"] != LAB_PACKAGE or scope["feature_inventory"] != "INCOMPLETE":
        raise ApplicabilityError("Applicability plan is limited to the incomplete synthetic lab inventory")
    if not isinstance(scope["artifact_sha256"], str) or not _SHA256.fullmatch(scope["artifact_sha256"]):
        raise ApplicabilityError("scope.artifact_sha256 must be lowercase SHA-256")
    pins = _catalog_pins(root["catalog_sources"], catalog)
    features = _rows(root, "features", "feature_id")
    questions = _rows(root, "questions", "question_id")
    local_tests = _rows(root, "local_tests", "test_id")
    evidence = _rows(root, "evidence", "evidence_ref_id")
    mappings = _rows(root, "mappings", "mapping_id")
    _validate_local_tests(local_tests)
    test_ids = {item["test_id"] for item in local_tests}
    _validate_evidence(path, evidence, test_ids)
    evidence_by_id = {item["evidence_ref_id"]: item for item in evidence}
    feature_ids = {item["feature_id"] for item in features}
    question_ids = {item["question_id"] for item in questions}
    for index, row in enumerate(features):
        location = f"features[{index}]"
        _object(row, location, {"feature_id", "title", "description", "source_evidence_ids", "review_state"})
        _text(row["title"], f"{location}.title")
        _text(row["description"], f"{location}.description")
        ids = _string_list(row["source_evidence_ids"], f"{location}.source_evidence_ids")
        if any(ref not in evidence_by_id or evidence_by_id[ref]["kind"] != "SOURCE_CONTEXT" for ref in ids):
            raise ApplicabilityError(f"{location} lacks declared source context")
        _review(row, location)
    for index, row in enumerate(questions):
        location = f"questions[{index}]"
        _object(row, location, {"question_id", "feature_id", "text", "local_test_ids", "evidence_ref_ids", "review_state"})
        if row["feature_id"] not in feature_ids:
            raise ApplicabilityError(f"{location} references an unknown feature")
        _text(row["text"], f"{location}.text")
        if not set(_string_list(row["local_test_ids"], f"{location}.local_test_ids")).issubset(test_ids):
            raise ApplicabilityError(f"{location} references an unregistered local test")
        refs = _string_list(row["evidence_ref_ids"], f"{location}.evidence_ref_ids")
        if not set(refs).issubset(evidence_by_id):
            raise ApplicabilityError(f"{location} references unknown evidence")
        if not any(evidence_by_id[ref]["kind"] == "RUNTIME_EVIDENCE_REQUIRED" for ref in refs):
            raise ApplicabilityError(f"{location} has no runtime evidence requirement")
        _review(row, location)
    entries = {entry.identifier: entry for entry in catalog.entries}
    versions = {pin["kind"]: pin["version"] for pin in pins}
    for index, row in enumerate(mappings):
        location = f"mappings[{index}]"
        _object(row, location, {"mapping_id", "question_id", "obligation_id", "catalog_kind",
                                "catalog_version", "relationship", "rationale", "review_state"})
        if row["question_id"] not in question_ids:
            raise ApplicabilityError(f"{location} references an unknown question")
        entry = entries.get(row["obligation_id"])
        if entry is None or entry.kind not in OBLIGATION_KINDS or row["catalog_kind"] != entry.kind:
            raise ApplicabilityError(f"{location} does not identify an imported obligation")
        if row["catalog_version"] != versions[_KIND_SOURCE[entry.kind]]:
            raise ApplicabilityError(f"{location} catalog version differs from source pin")
        if row["relationship"] != "PARTIAL_TOPIC_OVERLAP":
            raise ApplicabilityError(f"{location} cannot claim test equivalence or control assessment")
        _text(row["rationale"], f"{location}.rationale")
        _review(row, location)
    return ApplicabilityPlan(
        plan_id, root["plan_version"], sha256(data).hexdigest(), dict(scope), pins,
        features, questions, local_tests, evidence, mappings,
    )


def summarize_applicability(plan: ApplicabilityPlan, catalog: CatalogReport) -> dict[str, Any]:
    """Show every imported obligation; all applicability and assessment remain open."""
    _catalog_pins(list(plan.catalog_sources), catalog)
    versions = {source.kind: source.version for source in catalog.sources}
    linked: dict[str, list[dict[str, Any]]] = {}
    for mapping in plan.mappings:
        linked.setdefault(mapping["obligation_id"], []).append(mapping)
    obligations: list[dict[str, Any]] = []
    references: list[dict[str, Any]] = []
    for entry in catalog.entries:
        if entry.kind in OBLIGATION_KINDS:
            proposals = linked.get(entry.identifier, [])
            active = [item for item in proposals if item["review_state"] != "REJECTED"]
            obligations.append({
                "identifier": entry.identifier, "kind": entry.kind,
                "catalog_version": versions[_KIND_SOURCE[entry.kind]],
                "title": entry.title,
                "mapping_status": "EXPLICIT_UNVERIFIED" if active else "UNMAPPED",
                "mapping_ids": [item["mapping_id"] for item in proposals],
                "review_states": [item["review_state"] for item in proposals],
                "applicability": "UNKNOWN", "assessment_state": "NOT_ASSESSED",
                "control_verdict": None,
            })
        else:
            references.append({
                "identifier": entry.identifier, "kind": entry.kind,
                "catalog_version": versions.get(_KIND_SOURCE.get(entry.kind, ""), "unknown"),
                "status": "REFERENCE_ONLY_UNKNOWN", "assessment_state": "NOT_ASSESSED",
            })
    obligations.sort(key=lambda row: (row["kind"], row["identifier"]))
    references.sort(key=lambda row: (row["kind"], row["identifier"]))
    mapped = sum(row["mapping_status"] == "EXPLICIT_UNVERIFIED" for row in obligations)
    return {
        "plan": {
            "plan_id": plan.plan_id, "version": plan.version, "sha256": plan.plan_sha256,
            "scope": plan.scope, "catalog_sources": list(plan.catalog_sources),
            "review_verification": "NOT_AVAILABLE",
        },
        "counts": {
            "imported_entries": len(catalog.entries),
            "obligations": len(obligations), "reference_entries": len(references),
            "explicit_unverified_obligations": mapped,
            "unmapped_obligations": len(obligations) - mapped,
            "unknown_applicability": len(obligations),
            "not_assessed": len(obligations), "assessed": 0, "compliant": 0,
            "source_context_refs_verified": sum(e["kind"] == "SOURCE_CONTEXT" for e in plan.evidence),
            "runtime_evidence_attached": 0,
            "catalog_unparsed": len(catalog.unparsed),
        },
        "features": list(plan.features), "questions": list(plan.questions),
        "local_tests": list(plan.local_tests), "evidence_requirements": list(plan.evidence),
        "mappings": list(plan.mappings),
        "obligations": obligations, "reference_entries": references,
        "limitations": [
            "Review states are unverified declarations; no authenticated approval workflow is integrated",
            "Source-context hashes show local file identity, not runtime security behavior",
            "Runtime evidence requirements are not collected evidence records",
            "Partial topic links are not MASTG test implementations or MASVS control verdicts",
            "The feature inventory is incomplete and cannot establish NOT_APPLICABLE",
        ],
    }


def plan_lab_applicability(
    plan_path: str | Path = "configs/lab-applicability.example.json",
    catalog_config_path: str | Path = "configs/catalog.json",
) -> dict[str, Any]:
    """Convenience read-only planning API; no artifact or device access."""
    catalog = sync_catalog(catalog_config_path)
    plan = load_applicability_plan(plan_path, catalog)
    return summarize_applicability(plan, catalog)
