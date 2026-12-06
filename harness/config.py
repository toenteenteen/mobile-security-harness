"""Validated project scope. Configuration never substitutes for observed identity."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
from urllib.parse import urlsplit


class ConfigError(ValueError):
    pass


def _required(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{name} must be a non-empty string")
    result = value.strip()
    if result.startswith("env:"):
        env_name = result[4:]
        if not env_name or env_name not in os.environ or not os.environ[env_name].strip():
            raise ConfigError(f"{name}: missing environment variable {env_name}")
        result = os.environ[env_name].strip()
    return result


@dataclass(frozen=True)
class ScopeConfig:
    scope_id: str
    authorization: str
    artifact_path: Path
    package_id: str
    build_variant: str
    device_serial: str
    allowed_packages: tuple[str, ...]
    allowed_hosts: tuple[str, ...]
    workflow_path: Path
    evidence_root: Path
    config_path: Path

    def validate_package(self, package_id: str) -> None:
        if package_id not in self.allowed_packages:
            raise ConfigError(f"Package {package_id!r} is outside allowed_packages")

    def validate_url(self, url: str) -> None:
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ConfigError("Only absolute HTTP(S) URLs are allowed")
        if parts.hostname.lower() not in self.allowed_hosts:
            raise ConfigError(f"Host {parts.hostname!r} is outside allowed_hosts")

    def as_public_dict(self) -> dict:
        return {
            "scope_id": self.scope_id,
            "authorization_recorded": bool(self.authorization),
            "artifact_path": str(self.artifact_path),
            "package_id": self.package_id,
            "build_variant": self.build_variant,
            "device_serial": self.device_serial,
            "allowed_packages": list(self.allowed_packages),
            "allowed_hosts": list(self.allowed_hosts),
            "workflow_path": str(self.workflow_path),
            "evidence_root": str(self.evidence_root),
        }


def _resolve(base: Path, raw: object, field: str) -> Path:
    value = _required(raw, field)
    p = Path(value)
    return (p if p.is_absolute() else base / p).resolve()


def load_config(path: str | Path, *, require_artifact: bool = True) -> ScopeConfig:
    source = Path(path).resolve()
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Cannot read configuration {source}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("Configuration root must be a JSON object")
    base = source.parent
    artifact = _resolve(base, data.get("artifact_path"), "artifact_path")
    workflow = _resolve(base, data.get("workflow_path"), "workflow_path")
    evidence = _resolve(base, data.get("evidence_root"), "evidence_root")
    if require_artifact and not artifact.is_file():
        raise ConfigError(f"artifact_path does not exist: {artifact}. Build or supply the authorized APK")
    if not workflow.is_file():
        raise ConfigError(f"workflow_path does not exist: {workflow}")
    package = _required(data.get("package_id"), "package_id")
    serial = _required(data.get("device_serial"), "device_serial")
    allowed = data.get("allowed_packages")
    if not isinstance(allowed, list) or not allowed or any(not isinstance(v, str) for v in allowed):
        raise ConfigError("allowed_packages must be a non-empty list of package IDs")
    if package not in allowed:
        raise ConfigError("package_id must be in allowed_packages")
    hosts = data.get("allowed_hosts", [])
    if not isinstance(hosts, list) or any(not isinstance(v, str) for v in hosts):
        raise ConfigError("allowed_hosts must be a list of hostnames")
    variant = _required(data.get("build_variant"), "build_variant")
    if variant not in {"FULL", "NO_PROTECTION", "LAB"}:
        raise ConfigError("build_variant must be FULL, NO_PROTECTION, or LAB")
    authorization_raw = data.get("authorization")
    if isinstance(authorization_raw, str) and authorization_raw.strip().startswith("env:"):
        raise ConfigError("authorization must be a scope record label, not a secret reference")
    for name, raw in (("authorization", authorization_raw), ("scope_id", data.get("scope_id"))):
        if isinstance(raw, str) and raw.strip().upper() in {"REVIEW_REQUIRED", "TODO", "PLACEHOLDER"}:
            raise ConfigError(f"{name} is still a placeholder; record the approved scope before execution")
    return ScopeConfig(
        scope_id=_required(data.get("scope_id"), "scope_id"),
        authorization=_required(authorization_raw, "authorization"),
        artifact_path=artifact,
        package_id=package,
        build_variant=variant,
        device_serial=serial,
        allowed_packages=tuple(allowed),
        allowed_hosts=tuple(h.lower() for h in hosts),
        workflow_path=workflow,
        evidence_root=evidence,
        config_path=source,
    )
