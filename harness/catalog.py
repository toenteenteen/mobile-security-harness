"""Import pinned OWASP MASVS, MASWE, MASTG and profile references.

The catalog describes assessment obligations. Importing a control does not map,
implement, execute, or validate any security test.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any
from urllib.request import Request, urlopen


MAX_SNAPSHOT_BYTES = 2_000_000
MAX_API_BYTES = 1_000_000
_CONTROL_ID = re.compile(r"^MASVS-[A-Z]+-[1-9][0-9]*$")
_CATEGORY_ID = re.compile(r"^MASVS-[A-Z]+$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_COMMIT = re.compile(r"^[a-f0-9]{40}$")
_OFFICIAL_ASSET = (
    "https://github.com/OWASP/masvs/releases/download/"
    "v2.1.0/OWASP_MASVS.cdx.json"
)
_OFFICIAL_TAG_API = "https://api.github.com/repos/OWASP/masvs/git/ref/tags/v2.1.0"
_OFFICIAL_TAG_OBJECT_API = "https://api.github.com/repos/OWASP/masvs/git/tags/"
_PINNED_TAG_OBJECT = "1de2913fe799137ac4695eabaae633da693070cd"
_PINNED_COMMIT = "8e133d09f4140518ed04cc254b18be9ff4990ffc"
_MASWE_ID = re.compile(r"^MASWE-[0-9]{4}$")
_MASTG_TEST_ID = re.compile(r"^MASTG-TEST-[0-9]{4}$")
_PROFILE_IDS = {"L1": "MAS-L1", "L2": "MAS-L2", "R": "MAS-R", "P": "MAS-P"}
_MASWE_ASSET = "https://github.com/OWASP/maswe/releases/download/v1.0.0/OWASP_MASWE.yaml"
_MASWE_COMMIT = "308b82b4bbe29166934fb5a621b40471cfea61db"
_MASWE_TREE = "d27f36dc07b669261e5ca7ef7b555c7c448fb2a6"
_MASWE_ASSET_SHA256 = "55288b0ff60003691a877a693f28f07455a5352d5c0f9163b434b5a9e4b563d7"
_MASWE_SNAPSHOT_SHA256 = "702d6be7530811968d5ae404d08f6269f6bdff3cfea212094d0f6bbc50904e47"
_MASTG_COMMIT = "990472dbcffe126f5556045d60270c4ffdfdde72"
_MASTG_TREE = "ed5ddbfd4d50ee95c693fc7588792a20c3286819"
_MASTG_ARCHIVE_SHA256 = "63afcd62310c8cb62b29877753f6fe977619d9a9bf55a802b1983e3b568609a0"
_MASTG_SNAPSHOT_SHA256 = "9a03915d99edbc8781639180bf644a7a27bae8cf92965cee979b5842176c74c7"
_MASTG_PROFILE_PATH = "Document/0x03b-Testing-Profiles.md"


class CatalogError(ValueError):
    """A snapshot or its declared provenance cannot be trusted for import."""


@dataclass(frozen=True)
class CatalogEntry:
    identifier: str
    kind: str
    title: str
    description: str
    parent: str | None
    source_url: str
    platforms: tuple[str, ...] = ()
    profiles: tuple[str, ...] = ()
    lifecycle: str = "unknown"
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ImportIssue:
    location: str
    reason: str
    raw: Any


@dataclass(frozen=True)
class CatalogSource:
    kind: str
    version: str
    commit: str
    snapshot_sha256: str
    upstream_sha256: str
    provenance: str
    license: str
    url: str


@dataclass(frozen=True)
class CatalogRelation:
    source_id: str
    relationship: str
    target_id: str
    status: str
    candidates: tuple[str, ...] = ()
    source_field: str = ""


@dataclass
class CatalogReport:
    source: str
    version: str
    snapshot_sha256: str
    source_commit: str
    provenance: str
    retrieved_at: str
    license: str
    entries: list[CatalogEntry] = field(default_factory=list)
    rejected: list[ImportIssue] = field(default_factory=list)
    unsupported: list[ImportIssue] = field(default_factory=list)
    sources: list[CatalogSource] = field(default_factory=list)
    relationships: list[CatalogRelation] = field(default_factory=list)

    @property
    def unparsed(self) -> list[ImportIssue]:
        """Malformed records retained for review, never silently skipped."""
        return self.rejected

    @property
    def counts(self) -> dict[str, int]:
        return {
            "categories": sum(e.kind == "category" for e in self.entries),
            "controls": sum(e.kind == "control" for e in self.entries),
            "weaknesses": sum(e.kind == "weakness" for e in self.entries),
            "mastg_tests": sum(e.kind == "mastg_test" for e in self.entries),
            "mastg_legacy_tests": sum(e.kind == "mastg_legacy_test" for e in self.entries),
            "profiles": sum(e.kind == "profile" for e in self.entries),
            "relationships": len(self.relationships),
            "ambiguous_relationships": sum(r.status == "ambiguous" for r in self.relationships),
            "unmapped_relationships": sum(r.status in {"unmapped", "missing_target"} for r in self.relationships),
            "rejected": len(self.rejected),
            "unparsed": len(self.rejected),
            "unsupported": len(self.unsupported),
        }

    def to_dict(self, *, details: bool = False) -> dict[str, Any]:
        """Return a compact CLI summary, or the complete loss-aware catalog."""
        if details:
            result = asdict(self)
            result["counts"] = self.counts
            result["unparsed"] = result["rejected"]
            return result
        statuses: dict[str, int] = {}
        for relation in self.relationships:
            statuses[relation.status] = statuses.get(relation.status, 0) + 1
        unsupported_reasons: dict[str, int] = {}
        for issue in self.unsupported:
            unsupported_reasons[issue.reason] = unsupported_reasons.get(issue.reason, 0) + 1
        rejected_summary = [{"location": issue.location, "reason": issue.reason}
                            for issue in self.rejected[:20]]
        return {
            "source": self.source,
            "version": self.version,
            "snapshot_sha256": self.snapshot_sha256,
            "source_commit": self.source_commit,
            "provenance": self.provenance,
            "retrieved_at": self.retrieved_at,
            "license": self.license,
            "sources": [asdict(source) for source in self.sources],
            "counts": self.counts,
            "relationship_status_counts": statuses,
            "rejected": rejected_summary,
            "unparsed": rejected_summary,
            "rejected_truncated": len(self.rejected) > 20,
            "unsupported": {"count": len(self.unsupported), "reason_counts": unsupported_reasons},
            "unsupported_reason_counts": unsupported_reasons,
            "details_available": "to_dict(details=True) or write_details(path)",
        }

    def write_details(self, path: str | Path) -> Path:
        """Write the complete report, including raw unparsed records, to a chosen file."""
        output = Path(path)
        output.write_text(json.dumps(self.to_dict(details=True), ensure_ascii=False, indent=2),
                          encoding="utf-8")
        return output


def _load_json_file(path: Path, limit: int) -> tuple[dict[str, Any], bytes]:
    if not path.is_file():
        raise CatalogError(f"Catalog file does not exist: {path}")
    if path.stat().st_size > limit:
        raise CatalogError(f"Catalog file exceeds {limit} bytes: {path}")
    data = path.read_bytes()
    try:
        obj = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CatalogError(f"Invalid catalog JSON: {path}: {exc}") from exc
    if not isinstance(obj, dict):
        raise CatalogError(f"Catalog JSON root must be an object: {path}")
    return obj, data


def _source_config(config_path: Path) -> tuple[dict[str, Any], Path]:
    config, _ = _load_json_file(config_path, 100_000)
    source = config.get("source")
    if not isinstance(source, dict):
        raise CatalogError("Catalog config must contain a source object")
    if source.get("kind") != "owasp_masvs_cyclonedx":
        raise CatalogError("Only the official OWASP MASVS CycloneDX source is supported")
    if source.get("asset_url") != _OFFICIAL_ASSET or source.get("tag") != "v2.1.0":
        raise CatalogError("Catalog source must name the pinned official v2.1.0 asset")
    expected_hash = source.get("sha256")
    commit = source.get("commit")
    tag_object = source.get("tag_object")
    if not isinstance(expected_hash, str) or not _SHA256.fullmatch(expected_hash):
        raise CatalogError("Catalog source needs a lowercase SHA-256 checksum")
    if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
        raise CatalogError("Catalog source needs a 40-character release commit")
    if not isinstance(tag_object, str) or not _COMMIT.fullmatch(tag_object):
        raise CatalogError("Catalog source needs a 40-character annotated tag object")
    if commit != _PINNED_COMMIT or tag_object != _PINNED_TAG_OBJECT:
        raise CatalogError("Catalog release revision differs from the reviewed pin")
    relative = source.get("snapshot")
    if not isinstance(relative, str) or not relative:
        raise CatalogError("Catalog source needs a snapshot path")
    project_root = config_path.resolve().parent.parent
    snapshot = (project_root / relative).resolve()
    if not snapshot.is_relative_to(project_root):
        raise CatalogError("Catalog snapshot must remain inside the project")
    return source, snapshot


def _fetch(url: str, limit: int) -> bytes:
    request = Request(url, headers={"User-Agent": "mobile-security-harness-catalog/1"})
    with urlopen(request, timeout=15) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise CatalogError(f"Upstream response exceeds {limit} bytes")
    return data


def verify_upstream_revision(source: dict[str, Any], snapshot_bytes: bytes) -> None:
    """Verify both the tag's commit and the official release asset bytes.

    This is an opt-in online check. The release asset itself is not signed; the
    checksum records the exact bytes reviewed for this project.
    """
    try:
        ref = json.loads(_fetch(_OFFICIAL_TAG_API, MAX_API_BYTES))
        obj = ref.get("object", {})
        if obj.get("type") != "tag" or obj.get("sha") != source["tag_object"]:
            raise CatalogError("OWASP MASVS tag object differs from the pinned value")
        tag = json.loads(_fetch(_OFFICIAL_TAG_OBJECT_API + obj["sha"], MAX_API_BYTES))
        target = tag.get("object", {})
        if target.get("type") != "commit" or target.get("sha") != source["commit"]:
            raise CatalogError("OWASP MASVS release commit differs from the pinned value")
        if _fetch(_OFFICIAL_ASSET, MAX_SNAPSHOT_BYTES) != snapshot_bytes:
            raise CatalogError("Official release asset differs from the local snapshot")
    except CatalogError:
        raise
    except (OSError, ValueError, KeyError) as exc:
        raise CatalogError(f"Could not verify OWASP release online: {exc}") from exc


def sync_catalog(config_path: str | Path, *, verify_online: bool = False) -> CatalogReport:
    """Import MASVS obligations from a checked local snapshot.

    Online verification is optional so offline assessment remains possible. An
    offline report explicitly says the release commit was not rechecked online.
    """
    config_path = Path(config_path)
    source, snapshot = _source_config(config_path)
    document, data = _load_json_file(snapshot, MAX_SNAPSHOT_BYTES)
    digest = sha256(data).hexdigest()
    if digest != source["sha256"]:
        raise CatalogError("Catalog snapshot SHA-256 differs from pinned checksum")
    definitions = document.get("definitions")
    if not isinstance(definitions, dict):
        raise CatalogError("CycloneDX snapshot has no definitions object")
    standards = definitions.get("standards")
    if not isinstance(standards, list) or len(standards) != 1:
        raise CatalogError("CycloneDX snapshot must contain one standards definition")
    standard = standards[0]
    if not isinstance(standard, dict):
        raise CatalogError("CycloneDX standard definition must be an object")
    if standard.get("version") != source["tag"]:
        raise CatalogError("Snapshot's embedded MASVS version differs from pinned tag")
    if standard.get("bom-ref") != "MASVS-v2.1.0":
        raise CatalogError("Snapshot does not identify the expected MASVS standard")
    metadata = document.get("metadata")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("licenses"), list):
        raise CatalogError("CycloneDX snapshot has no license metadata")
    license_ids = [
        record.get("license", {}).get("id")
        for record in metadata["licenses"]
        if isinstance(record, dict)
    ]
    if "CC-BY-SA-4.0" not in license_ids:
        raise CatalogError("Snapshot does not carry expected CC-BY-SA-4.0 attribution")
    if verify_online:
        verify_upstream_revision(source, data)
    report = CatalogReport(
        source=_OFFICIAL_ASSET,
        version=source["tag"],
        snapshot_sha256=digest,
        source_commit=source["commit"],
        provenance=(
            "release_tag_and_asset_verified_online"
            if verify_online
            else "pinned_checksum_verified_offline; release_tag_not_rechecked"
        ),
        retrieved_at=str(source.get("retrieved_at", "unknown")),
        license="CC-BY-SA-4.0",
    )
    report.sources.append(CatalogSource(
        kind="owasp_masvs_cyclonedx", version=source["tag"],
        commit=source["commit"], snapshot_sha256=digest,
        upstream_sha256=digest, provenance=report.provenance,
        license=report.license, url=_OFFICIAL_ASSET,
    ))
    requirements = standard.get("requirements")
    if not isinstance(requirements, list):
        raise CatalogError("MASVS standard has no requirements list")
    seen: set[str] = set()
    for index, raw in enumerate(requirements):
        location = f"definitions.standards[0].requirements[{index}]"
        if not isinstance(raw, dict):
            report.rejected.append(ImportIssue(location, "entry is not an object", raw))
            continue
        identifier = raw.get("identifier")
        title = raw.get("title")
        if not isinstance(identifier, str) or not isinstance(title, str) or not title.strip():
            report.rejected.append(ImportIssue(location, "missing identifier or title", raw))
            continue
        if identifier in seen:
            report.rejected.append(ImportIssue(location, "duplicate identifier", raw))
            continue
        seen.add(identifier)
        if _CONTROL_ID.fullmatch(identifier):
            kind = "control"
        elif _CATEGORY_ID.fullmatch(identifier):
            kind = "category"
        else:
            report.unsupported.append(ImportIssue(location, "unknown identifier namespace", raw))
            continue
        parent = raw.get("parent")
        if kind == "control" and not isinstance(parent, str):
            report.rejected.append(ImportIssue(location, "control has no parent category", raw))
            continue
        if kind == "category" and parent is not None:
            report.rejected.append(ImportIssue(location, "category has unexpected parent", raw))
            continue
        if raw.get("bom-ref") != identifier:
            report.rejected.append(ImportIssue(location, "bom-ref and identifier differ", raw))
            continue
        if kind == "control":
            source_url = (
                f"https://github.com/OWASP/masvs/blob/{source['commit']}"
                f"/controls/{identifier}.md"
            )
        else:
            source_url = "https://mas.owasp.org/MASVS/"
        report.entries.append(
            CatalogEntry(
                identifier=identifier,
                kind=kind,
                title=title.strip(),
                description=str(raw.get("text", "")),
                parent=parent,
                source_url=source_url,
                raw=raw,
            )
        )
        for key, value in raw.items():
            if key not in {"bom-ref", "identifier", "title", "text", "parent"}:
                report.unsupported.append(
                    ImportIssue(f"{location}.{key}", "unhandled requirement field", value)
                )
    categories = {entry.identifier for entry in report.entries if entry.kind == "category"}
    for entry in list(report.entries):
        if entry.kind == "control" and entry.parent not in categories:
            report.entries.remove(entry)
            report.rejected.append(
                ImportIssue(entry.identifier, "parent category was not imported", entry.raw)
            )
    for key, value in standard.items():
        if key not in {"bom-ref", "name", "version", "description", "owner", "requirements", "externalReferences"}:
            report.unsupported.append(ImportIssue(f"standard.{key}", "unhandled standard field", value))
    _sync_extensions(config_path, report, verify_online=verify_online)
    return report


def _project_file(config_path: Path, relative: Any) -> Path:
    if not isinstance(relative, str) or not relative:
        raise CatalogError("Catalog extension needs a snapshot path")
    root = config_path.resolve().parent.parent
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise CatalogError("Catalog extension snapshot must remain inside the project")
    return path


def _checked_extension_config(config_path: Path) -> dict[str, dict[str, Any]]:
    config, _ = _load_json_file(config_path, 100_000)
    extra = config.get("additional_sources", [])
    if not isinstance(extra, list):
        raise CatalogError("additional_sources must be a list")
    if not extra:
        return {}
    expected = {
        "owasp_maswe_yaml": {
            "tag": "v1.0.0", "commit": _MASWE_COMMIT, "tree_sha": _MASWE_TREE,
            "asset_url": _MASWE_ASSET, "source_sha256": _MASWE_ASSET_SHA256,
            "sha256": _MASWE_SNAPSHOT_SHA256,
        },
        "owasp_mastg_metadata": {
            "tag": "v2.0.0", "commit": _MASTG_COMMIT, "tree_sha": _MASTG_TREE,
            "archive_sha256": _MASTG_ARCHIVE_SHA256,
            "sha256": _MASTG_SNAPSHOT_SHA256,
        },
    }
    by_kind: dict[str, dict[str, Any]] = {}
    for item in extra:
        if not isinstance(item, dict) or item.get("kind") not in expected:
            raise CatalogError("Unknown catalog extension source")
        kind = item["kind"]
        if kind in by_kind:
            raise CatalogError(f"Duplicate catalog extension source: {kind}")
        for key, value in expected[kind].items():
            if item.get(key) != value:
                raise CatalogError(f"Catalog extension {kind} {key} differs from reviewed pin")
        _project_file(config_path, item.get("snapshot"))
        if kind == "owasp_maswe_yaml":
            _project_file(config_path, item.get("source_snapshot"))
        by_kind[kind] = item
    if set(by_kind) != set(expected):
        raise CatalogError("Catalog extensions must include both pinned MASWE and MASTG sources")
    return by_kind


def _verify_git_pin(repo: str, tag: str, commit: str, tree_sha: str) -> None:
    try:
        ref = json.loads(_fetch(f"https://api.github.com/repos/{repo}/git/ref/tags/{tag}", MAX_API_BYTES))
        obj = ref.get("object", {})
        if obj.get("type") == "tag":
            annotated = json.loads(_fetch(obj["url"], MAX_API_BYTES))
            obj = annotated.get("object", {})
        if obj.get("type") != "commit" or obj.get("sha") != commit:
            raise CatalogError(f"Official {repo} tag differs from pinned commit")
        git_commit = json.loads(_fetch(f"https://api.github.com/repos/{repo}/git/commits/{commit}", MAX_API_BYTES))
        if git_commit.get("tree", {}).get("sha") != tree_sha:
            raise CatalogError(f"Official {repo} root tree differs from pinned tree")
    except CatalogError:
        raise
    except (OSError, ValueError, KeyError) as exc:
        raise CatalogError(f"Could not verify official {repo} Git revision: {exc}") from exc


def _profile_labels(value: Any, location: str, report: CatalogReport) -> tuple[str, ...]:
    if not isinstance(value, list):
        report.rejected.append(ImportIssue(location, "profiles must be a list", value))
        return ()
    labels: list[str] = []
    for index, label in enumerate(value):
        profile = _PROFILE_IDS.get(label) if isinstance(label, str) else None
        if profile is None:
            report.unsupported.append(ImportIssue(
                f"{location}[{index}]", "unknown profile identifier", label,
            ))
        elif profile not in labels:
            labels.append(profile)
    return tuple(labels)


def _record_unhandled(report: CatalogReport, location: str, raw: dict[str, Any], handled: set[str]) -> None:
    for key, value in raw.items():
        if key not in handled:
            report.unsupported.append(ImportIssue(
                f"{location}.{key}", "field retained but not interpreted", value,
            ))


def _import_maswe(
    config_path: Path, source: dict[str, Any], report: CatalogReport, *, verify_online: bool,
) -> dict[str, tuple[str, ...]]:
    yaml_path = _project_file(config_path, source["source_snapshot"])
    if not yaml_path.is_file() or yaml_path.stat().st_size > 1_000_000:
        raise CatalogError("Pinned MASWE YAML asset is absent or too large")
    yaml_bytes = yaml_path.read_bytes()
    if sha256(yaml_bytes).hexdigest() != _MASWE_ASSET_SHA256:
        raise CatalogError("MASWE release YAML SHA-256 differs from reviewed pin")
    snapshot, data = _load_json_file(_project_file(config_path, source["snapshot"]), MAX_SNAPSHOT_BYTES)
    if sha256(data).hexdigest() != _MASWE_SNAPSHOT_SHA256:
        raise CatalogError("Normalized MASWE snapshot SHA-256 differs from reviewed pin")
    for key, value in {
        "schema_version": 1, "source_project": "OWASP/maswe", "tag": "v1.0.0",
        "commit": _MASWE_COMMIT, "tree_sha": _MASWE_TREE,
        "source_asset_sha256": _MASWE_ASSET_SHA256, "license": "CC-BY-SA-4.0",
    }.items():
        if snapshot.get(key) != value:
            raise CatalogError(f"Normalized MASWE snapshot has unexpected {key}")
    metadata = snapshot.get("metadata")
    weaknesses = snapshot.get("weaknesses")
    if not isinstance(metadata, dict) or metadata.get("version") != "v1.0.0" or not isinstance(weaknesses, dict):
        raise CatalogError("Normalized MASWE snapshot lacks versioned weaknesses")
    if verify_online:
        _verify_git_pin("OWASP/maswe", "v1.0.0", _MASWE_COMMIT, _MASWE_TREE)
        if _fetch(_MASWE_ASSET, 1_000_000) != yaml_bytes:
            raise CatalogError("Official MASWE release asset differs from bundled YAML")
    report.sources.append(CatalogSource(
        kind="owasp_maswe_yaml", version="v1.0.0", commit=_MASWE_COMMIT,
        snapshot_sha256=sha256(data).hexdigest(), upstream_sha256=_MASWE_ASSET_SHA256,
        provenance=("release_asset_and_tag_verified_online; normalized_snapshot_checksum_verified"
                    if verify_online else "pinned_checksums_verified_offline; upstream_not_rechecked"),
        license="CC-BY-SA-4.0", url=_MASWE_ASSET,
    ))
    _record_unhandled(report, "maswe.metadata", metadata, {"title", "remarks", "version"})
    control_ids = {entry.identifier for entry in report.entries if entry.kind == "control"}
    reverse: dict[str, set[str]] = {}
    for identifier, raw in weaknesses.items():
        location = f"maswe.weaknesses.{identifier}"
        if not isinstance(identifier, str) or not _MASWE_ID.fullmatch(identifier) or not isinstance(raw, dict):
            report.rejected.append(ImportIssue(location, "invalid weakness key or record", raw))
            continue
        if raw.get("id") != identifier or not isinstance(raw.get("title"), str) or not raw["title"].strip():
            report.rejected.append(ImportIssue(location, "weakness ID/title mismatch", raw))
            continue
        if not isinstance(raw.get("platform"), list) or not all(p in {"android", "ios"} for p in raw["platform"]):
            report.rejected.append(ImportIssue(location, "invalid weakness platform list", raw))
            continue
        if not isinstance(raw.get("profiles"), list):
            report.rejected.append(ImportIssue(location, "invalid weakness profile list", raw))
            continue
        mappings = raw.get("mappings")
        if not isinstance(mappings, dict):
            report.rejected.append(ImportIssue(location, "weakness mappings are not an object", raw))
            continue
        controls = mappings.get("masvs-v2", [])
        beta_ids = mappings.get("maswe-beta", [])
        if not isinstance(controls, list) or not isinstance(beta_ids, list):
            report.rejected.append(ImportIssue(location, "invalid weakness mapping list", raw))
            continue
        profiles = _profile_labels(raw["profiles"], f"{location}.profiles", report)
        report.entries.append(CatalogEntry(
            identifier=identifier, kind="weakness", title=raw["title"].strip(),
            description=str(raw.get("requirement", "")), parent=None,
            source_url=_MASWE_ASSET,
            platforms=tuple(dict.fromkeys(raw["platform"])), profiles=profiles,
            lifecycle="published", raw=raw,
        ))
        for index, control in enumerate(controls):
            if not isinstance(control, str) or not _CONTROL_ID.fullmatch(control):
                report.unsupported.append(ImportIssue(f"{location}.mappings.masvs-v2[{index}]", "invalid MASVS control ID", control))
                continue
            report.relationships.append(CatalogRelation(
                identifier, "maps_to_masvs_control", control,
                "resolved" if control in control_ids else "missing_target",
                source_field="mappings.masvs-v2",
            ))
        for index, beta_id in enumerate(beta_ids):
            if isinstance(beta_id, str) and _MASWE_ID.fullmatch(beta_id):
                reverse.setdefault(beta_id, set()).add(identifier)
            else:
                report.unsupported.append(ImportIssue(f"{location}.mappings.maswe-beta[{index}]", "invalid beta weakness ID", beta_id))
        _record_unhandled(report, location, raw, {"id", "title", "requirement", "platform", "profiles", "mappings"})
        _record_unhandled(report, f"{location}.mappings", mappings, {"masvs-v2", "maswe-beta"})
    return {old: tuple(sorted(stable)) for old, stable in reverse.items()}


def _import_profiles(document: dict[str, Any], report: CatalogReport, commit: str) -> None:
    if document.get("path") != _MASTG_PROFILE_PATH or not isinstance(document.get("text"), str):
        raise CatalogError("MASTG snapshot lacks the pinned profile document")
    text = document["text"]
    if sha256(text.encode("utf-8")).hexdigest() != document.get("sha256"):
        raise CatalogError("MASTG profile document checksum differs from snapshot")
    headings = list(re.finditer(r"^#### (MAS-(?:L1|L2|R|P)) - ([^\r\n]+)$", text, re.MULTILINE))
    if {match.group(1) for match in headings} != set(_PROFILE_IDS.values()) or len(headings) != 4:
        raise CatalogError("MASTG profile document does not define the four pinned profiles")
    url = f"https://github.com/OWASP/mastg/blob/{commit}/{_MASTG_PROFILE_PATH}"
    for match in headings:
        next_heading = re.search(r"^#{2,4} ", text[match.end():], re.MULTILINE)
        end = match.end() + next_heading.start() if next_heading else len(text)
        report.entries.append(CatalogEntry(
            identifier=match.group(1), kind="profile", title=match.group(2).strip(),
            description=text[match.end():end].strip(), parent=None, source_url=url,
            lifecycle="reference", raw={
                "heading": match.group(0), "source_path": document["path"],
                "source_blob_sha": document.get("blob_sha"),
            },
        ))


def _import_mastg(
    config_path: Path, source: dict[str, Any], report: CatalogReport,
    beta_mapping: dict[str, tuple[str, ...]], *, verify_online: bool,
) -> None:
    snapshot, data = _load_json_file(_project_file(config_path, source["snapshot"]), MAX_SNAPSHOT_BYTES)
    if sha256(data).hexdigest() != _MASTG_SNAPSHOT_SHA256:
        raise CatalogError("MASTG metadata snapshot SHA-256 differs from reviewed pin")
    for key, value in {
        "schema_version": 1, "source_project": "OWASP/mastg", "tag": "v2.0.0",
        "commit": _MASTG_COMMIT, "tree_sha": _MASTG_TREE,
        "archive_sha256": _MASTG_ARCHIVE_SHA256, "license": "CC-BY-SA-4.0",
    }.items():
        if snapshot.get(key) != value:
            raise CatalogError(f"MASTG metadata snapshot has unexpected {key}")
    tests = snapshot.get("tests")
    profile_doc = snapshot.get("profiles_document")
    if not isinstance(tests, list) or not isinstance(profile_doc, dict):
        raise CatalogError("MASTG metadata snapshot lacks tests or profiles")
    if verify_online:
        _verify_git_pin("OWASP/mastg", "v2.0.0", _MASTG_COMMIT, _MASTG_TREE)
        tree = json.loads(_fetch(
            f"https://api.github.com/repos/OWASP/mastg/git/trees/{_MASTG_COMMIT}?recursive=1",
            5_000_000,
        ))
        if tree.get("truncated"):
            raise CatalogError("Official MASTG Git tree is truncated")
        blobs = {item.get("path"): item.get("sha") for item in tree.get("tree", [])
                 if isinstance(item, dict) and item.get("type") == "blob"}
        for item in tests + [profile_doc]:
            if not isinstance(item, dict) or blobs.get(item.get("path")) != item.get("blob_sha"):
                raise CatalogError("MASTG source blob differs from pinned metadata manifest")
    report.sources.append(CatalogSource(
        kind="owasp_mastg_metadata", version="v2.0.0", commit=_MASTG_COMMIT,
        snapshot_sha256=sha256(data).hexdigest(), upstream_sha256=_MASTG_ARCHIVE_SHA256,
        provenance=("tag_tree_and_blob_ids_verified_online; extracted_metadata_snapshot_checksum_verified"
                    if verify_online else "pinned_snapshot_checksum_verified_offline; upstream_not_rechecked"),
        license="CC-BY-SA-4.0",
        url="https://github.com/OWASP/mastg/releases/tag/v2.0.0",
    ))
    _import_profiles(profile_doc, report, _MASTG_COMMIT)
    seen: set[str] = {entry.identifier for entry in report.entries}
    deferred_covered: list[tuple[str, str]] = []
    control_ids = {entry.identifier for entry in report.entries if entry.kind == "control"}
    for index, item in enumerate(tests):
        location = f"mastg.tests[{index}]"
        if not isinstance(item, dict):
            report.rejected.append(ImportIssue(location, "test record is not an object", item))
            continue
        path, raw = item.get("path"), item.get("fields")
        match = re.fullmatch(r"(tests-beta|tests)/(android|ios)/(MASVS-[A-Z]+)/(?P<id>MASTG-TEST-[0-9]{4})\.md", path) if isinstance(path, str) else None
        if not match or not isinstance(raw, dict) or not isinstance(item.get("frontmatter"), str):
            report.rejected.append(ImportIssue(location, "invalid test path or frontmatter", item))
            continue
        identifier = match.group("id")
        if (match.group(1) == "tests-beta" and raw.get("id") != identifier) or (match.group(1) == "tests" and raw.get("id", identifier) != identifier):
            report.rejected.append(ImportIssue(location, "test ID differs from source path", item))
            continue
        source_platform = raw.get("platform")
        if identifier in seen or source_platform not in {match.group(2), "network"} or match.group(3) not in {entry.identifier for entry in report.entries if entry.kind == "category"}:
            report.rejected.append(ImportIssue(location, "duplicate ID, platform or category mismatch", item))
            continue
        if not isinstance(raw.get("title"), str) or not raw["title"].strip() or not isinstance(raw.get("profiles"), list):
            report.rejected.append(ImportIssue(location, "missing test title or profiles", item))
            continue
        if not isinstance(item.get("blob_sha"), str) or not _COMMIT.fullmatch(item["blob_sha"]):
            report.rejected.append(ImportIssue(location, "invalid source blob ID", item))
            continue
        is_v2 = match.group(1) == "tests-beta"
        weakness = raw.get("weakness")
        if is_v2 and (not isinstance(weakness, str) or not _MASWE_ID.fullmatch(weakness)):
            report.rejected.append(ImportIssue(location, "missing v2 beta weakness ID", item))
            continue
        seen.add(identifier)
        profiles = _profile_labels(raw["profiles"], f"{location}.profiles", report)
        status = raw.get("status")
        if status is not None and status not in {"deprecated", "placeholder"}:
            report.unsupported.append(ImportIssue(f"{location}.status", "unknown lifecycle status", status))
        report.entries.append(CatalogEntry(
            identifier=identifier, kind="mastg_test" if is_v2 else "mastg_legacy_test",
            title=raw["title"].strip(), description="", parent=match.group(3),
            source_url=f"https://github.com/OWASP/mastg/blob/{_MASTG_COMMIT}/{path}",
            platforms=(source_platform,), profiles=profiles,
            lifecycle=status if isinstance(status, str) else "unspecified",
            raw={"fields": raw, "source_path": path, "source_blob_sha": item["blob_sha"],
                 "frontmatter": item["frontmatter"]},
        ))
        if is_v2:
            candidates = beta_mapping.get(weakness, ())
            relation_status = "mapped_unique" if len(candidates) == 1 else "ambiguous" if candidates else "unmapped"
            report.relationships.append(CatalogRelation(
                identifier, "references_maswe_beta", weakness, relation_status, candidates,
                "MASTG v2.0.0 weakness; MASWE v1.0.0 mappings.maswe-beta",
            ))
            handled = {"id", "title", "platform", "profiles", "weakness", "status"}
        else:
            for control in raw.get("masvs_v2_id", []):
                if isinstance(control, str):
                    report.relationships.append(CatalogRelation(
                        identifier, "legacy_maps_to_masvs_control", control,
                        "resolved" if control in control_ids else "missing_target",
                        source_field="masvs_v2_id",
                    ))
                else:
                    report.unsupported.append(ImportIssue(location, "invalid legacy MASVS control ID", control))
            for covered in raw.get("covered_by", []):
                if isinstance(covered, str) and _MASTG_TEST_ID.fullmatch(covered):
                    deferred_covered.append((identifier, covered))
                else:
                    report.unsupported.append(ImportIssue(location, "invalid covered_by test ID", covered))
            handled = {"title", "platform", "profiles", "status", "masvs_v2_id", "covered_by"}
        _record_unhandled(report, location, raw, handled)
    for old, replacement in deferred_covered:
        report.relationships.append(CatalogRelation(
            old, "covered_by", replacement,
            "resolved" if replacement in seen else "missing_target",
            source_field="covered_by",
        ))


def _sync_extensions(config_path: Path, report: CatalogReport, *, verify_online: bool) -> None:
    sources = _checked_extension_config(config_path)
    if not sources:
        return
    beta_mapping = _import_maswe(config_path, sources["owasp_maswe_yaml"], report, verify_online=verify_online)
    _import_mastg(config_path, sources["owasp_mastg_metadata"], report, beta_mapping, verify_online=verify_online)


def catalog_diff(baseline: CatalogReport, current: CatalogReport) -> dict[str, list[str]]:
    """Compare source obligations without treating a changed control as a verdict."""
    old = {entry.identifier: entry for entry in baseline.entries}
    new = {entry.identifier: entry for entry in current.entries}
    return {
        "added": sorted(new.keys() - old.keys()),
        "removed": sorted(old.keys() - new.keys()),
        "changed": sorted(
            key for key in new.keys() & old.keys() if new[key].raw != old[key].raw
        ),
    }
