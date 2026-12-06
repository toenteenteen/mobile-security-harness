"""Appium UI observation of the source-controlled Android log lab only.

This is an observation channel, not a security evaluator. It never exports
page source or screenshots and never assigns PASS/FAIL or MASVS coverage.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time
import xml.etree.ElementTree as ET
from uuid import uuid4

from .appium_adapter import AppiumAdapter, AppiumError
from .artifact import ArtifactError, inspect_apk, verify_installed_apk
from .config import ScopeConfig
from .device import ADBDevice, DeviceError, DeviceLease
from .ui import UIError, UIScreen, load_workflow, parse_hierarchy


LAB_PACKAGE = "com.example.harnesslab"
WORKFLOW = "secure_log_control"
BUTTON = LAB_PACKAGE + ":id/secure_button"
POSTCONDITION = "SECURE_DONE"
_SERIAL = re.compile(r"emulator-[0-9]+\Z")
_BOUNDS = re.compile(r"^\[(\d+),(\d+)\]\[(\d+),(\d+)\]$")


class AppiumLabError(ValueError):
    """The observation was outside the synthetic lab contract."""


@dataclass(frozen=True)
class AppiumLabObservation:
    schema_version: int
    tool: str
    observation_id: str
    captured_at: str
    scope_id: str
    artifact_sha256: str
    package_id: str
    device_serial: str
    device_fingerprint: str
    workflow: str
    validation_kind: str
    security_verdict: None
    status: str
    reason_code: str
    installed_identity_before: bool
    installed_identity_after: bool
    device_stable: bool
    foreground_before_tap: bool
    foreground_after_tap: bool
    postcondition_observed: bool
    page_before_sha256: str | None
    page_after_sha256: str | None
    session_closed: bool
    metadata_path: str

    def to_dict(self) -> dict:
        return asdict(self)


def _validate_scope(config: ScopeConfig) -> None:
    if (config.package_id != LAB_PACKAGE or config.build_variant != "LAB"
            or config.allowed_packages != (LAB_PACKAGE,)
            or not isinstance(config.authorization, str)
            or not config.authorization.strip()
            or config.authorization.strip().upper() in {"TODO", "PLACEHOLDER", "REVIEW_REQUIRED"}
            or not isinstance(config.scope_id, str)
            or not config.scope_id.strip()
            or config.scope_id.strip().upper() in {"TODO", "PLACEHOLDER", "REVIEW_REQUIRED"}):
        raise AppiumLabError("Appium observation requires the authorized synthetic log lab scope")
    if not _SERIAL.fullmatch(config.device_serial):
        raise AppiumLabError("Appium observation requires an explicit lab emulator serial")


def _validate_workflow(config: ScopeConfig) -> None:
    workflow = load_workflow(config.workflow_path, WORKFLOW)
    expected = {"action": "tap", "selector": {"resource_id": BUTTON},
                "postcondition": POSTCONDITION, "timeout_seconds": 8}
    if (workflow.package_id != LAB_PACKAGE or workflow.role != "synthetic"
            or len(workflow.steps) != 1 or workflow.steps[0] != expected
            or workflow.max_steps < 1):
        raise AppiumLabError("Appium observation requires the registered secure synthetic workflow")


def _parse_page(source: str) -> UIScreen:
    """Normalize Appium UiAutomator2 XML to the existing bounded UI parser."""
    if len(source.encode("utf-8")) > 2_000_000 or "<!DOCTYPE" in source.upper() or "<!ENTITY" in source.upper():
        raise UIError("Appium page source is too large or contains forbidden declarations")
    try:
        root = ET.fromstring(source)
    except ET.ParseError as exc:
        raise UIError("Invalid Appium page source XML") from exc
    normalized = ET.Element("hierarchy")
    for element in root.iter():
        attributes = element.attrib
        package = attributes.get("package")
        resource_id = attributes.get("resource-id", "")
        bounds_ok = _BOUNDS.fullmatch(attributes.get("bounds", "")) is not None
        if resource_id == BUTTON and (package != LAB_PACKAGE or not bounds_ok):
            raise UIError("Selected lab resource ID has ambiguous package or bounds")
        if package not in {None, "", LAB_PACKAGE} and attributes.get("clickable") == "true" and not bounds_ok:
            raise UIError("Foreign clickable UI node has no verifiable bounds")
        if package is None or not bounds_ok:
            continue
        ET.SubElement(normalized, "node", attributes)
    return parse_hierarchy(ET.tostring(normalized, encoding="unicode"))


def _target_screen(client: AppiumAdapter, device: ADBDevice) -> tuple[UIScreen, str]:
    if device.foreground_package() != LAB_PACKAGE:
        raise UIError("Selected lab package is not foreground")
    source = client.page_source()
    screen = _parse_page(source)
    if any(node.package_id == "com.android.systemui" and "keyguard" in node.resource_id
           for node in screen.nodes):
        raise UIError("Device keyguard is visible")
    if any(node.resource_id.startswith(LAB_PACKAGE + ":") and node.package_id != LAB_PACKAGE
           for node in screen.nodes):
        raise UIError("Resource ID and observed package disagree")
    if not any(node.package_id == LAB_PACKAGE for node in screen.nodes):
        raise UIError("Selected lab package has no observable UI nodes")
    return screen, hashlib.sha256(source.encode("utf-8")).hexdigest()


def _uncovered_button(screen: UIScreen) -> None:
    if screen.contains_text(POSTCONDITION, package_id=LAB_PACKAGE):
        raise UIError("Registered secure postcondition was already visible before the tap")
    button = screen.find({"resource_id": BUTTON})
    if button.package_id != LAB_PACKAGE or not button.clickable:
        raise UIError("Selected lab button is not clickable in its package")
    x1, y1, x2, y2 = button.bounds
    if x2 <= x1 or y2 <= y1 or x2 > 10000 or y2 > 10000:
        raise UIError("Selected lab button has invalid bounds")
    cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
    if any(other.package_id not in {"", LAB_PACKAGE} and other.clickable
           and other.bounds[0] <= cx < other.bounds[2]
           and other.bounds[1] <= cy < other.bounds[3]
           for other in screen.nodes):
        raise UIError("A foreign clickable window covers the selected lab button")


def _is_link(path: Path) -> bool:
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def _metadata_path(config: ScopeConfig, observation_id: str) -> Path:
    root = config.evidence_root
    if _is_link(root):
        raise AppiumLabError("Evidence root may not be a link")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    current = root.resolve(strict=True)
    for name in ("tool-observations", "appium"):
        child = current / name
        if _is_link(child):
            raise AppiumLabError("Tool observation directory may not be a link")
        child.mkdir(mode=0o700, exist_ok=True)
        resolved = child.resolve(strict=True)
        if resolved.parent != current:
            raise AppiumLabError("Tool observation directory escapes evidence root")
        current = resolved
    return current / f"{observation_id}.json"


def _save(observation: AppiumLabObservation) -> None:
    path = Path(observation.metadata_path)
    data = json.dumps(observation.to_dict(), ensure_ascii=False, indent=2) + "\n"
    fd, temporary = tempfile.mkstemp(prefix=".appium-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def observe_synthetic_ui(config: ScopeConfig, *, server_url: str = "http://127.0.0.1:4723") -> AppiumLabObservation:
    """Tap one secure synthetic button through local Appium; retain metadata only."""
    _validate_scope(config)
    _validate_workflow(config)
    artifact = inspect_apk(config.artifact_path)
    if artifact.package_id != LAB_PACKAGE or not artifact.signature_verified:
        raise AppiumLabError("Selected signed APK is not the synthetic log lab")
    observation_id = str(uuid4())
    destination = _metadata_path(config, observation_id)
    device = ADBDevice(config.device_serial)
    client = AppiumAdapter(server_url)
    before_ok = False
    after_ok = False
    device_stable = False
    foreground_before = False
    foreground_after = False
    postcondition = False
    page_before = None
    page_after = None
    session_closed = True
    reason = "WORKFLOW_UNVERIFIED"
    with DeviceLease(config.device_serial, config.evidence_root.parent / ".leases"):
        try:
            initial = device.snapshot()
        except DeviceError as exc:
            raise AppiumLabError("Selected lab emulator state could not be established") from exc
        if not initial.emulator:
            raise AppiumLabError("Appium observation currently permits only a selected lab emulator")
        try:
            before_ok = verify_installed_apk(device.adb, device.serial, LAB_PACKAGE, artifact).get("verified") is True
            if not before_ok:
                reason = "INSTALLED_APK_UNVERIFIED"
            else:
                try:
                    client.open(serial=config.device_serial, package_id=LAB_PACKAGE, activity=".MainActivity")
                    deadline = time.monotonic() + 8
                    while True:
                        try:
                            screen, page_before = _target_screen(client, device)
                            foreground_before = True
                            break
                        except (AppiumError, DeviceError, UIError):
                            if time.monotonic() >= deadline:
                                raise
                            time.sleep(0.25)
                    _uncovered_button(screen)
                    client.tap_resource_id(BUTTON)
                    deadline = time.monotonic() + 8
                    while time.monotonic() < deadline:
                        screen, page_after = _target_screen(client, device)
                        foreground_after = True
                        if screen.contains_text(POSTCONDITION, package_id=LAB_PACKAGE):
                            postcondition = True
                            break
                        time.sleep(0.25)
                    reason = "OBSERVED" if postcondition else "POSTCONDITION_UNVERIFIED"
                except (AppiumError, DeviceError, UIError, OSError, TimeoutError):
                    reason = "APPIUM_OR_UI_ERROR_REDACTED"
                finally:
                    try:
                        client.close()
                    except (AppiumError, OSError, TimeoutError):
                        session_closed = False
            try:
                after_ok = verify_installed_apk(device.adb, device.serial, LAB_PACKAGE, artifact).get("verified") is True
                current = device.snapshot()
                device_stable = bool(current.emulator and current.fingerprint == initial.fingerprint)
            except (ArtifactError, DeviceError, OSError, TimeoutError):
                after_ok = False
                device_stable = False
        except (ArtifactError, DeviceError, OSError, TimeoutError):
            reason = "DEVICE_OR_IDENTITY_ERROR_REDACTED"
    observed = bool(before_ok and after_ok and device_stable and foreground_before
                    and foreground_after and postcondition and session_closed)
    if not observed and reason == "OBSERVED":
        reason = "POST_RUN_IDENTITY_OR_CLEANUP_UNVERIFIED"
    result = AppiumLabObservation(
        schema_version=1,
        tool="appium",
        observation_id=observation_id,
        captured_at=datetime.now(timezone.utc).isoformat(),
        scope_id=config.scope_id,
        artifact_sha256=artifact.sha256,
        package_id=LAB_PACKAGE,
        device_serial=config.device_serial,
        device_fingerprint=initial.fingerprint,
        workflow=WORKFLOW,
        validation_kind="UI_OBSERVATION",
        security_verdict=None,
        status="OBSERVED" if observed else "INCONCLUSIVE",
        reason_code=reason,
        installed_identity_before=before_ok,
        installed_identity_after=after_ok,
        device_stable=device_stable,
        foreground_before_tap=foreground_before,
        foreground_after_tap=foreground_after,
        postcondition_observed=postcondition,
        page_before_sha256=page_before,
        page_after_sha256=page_after,
        session_closed=session_closed,
        metadata_path=str(destination),
    )
    _save(result)
    return result
