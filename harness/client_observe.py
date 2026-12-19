"""Bounded client observation for an explicitly scoped, already installed APK.

This lane records one registered UI workflow and app-PID logcat. A log pattern
match is an observation, never a vulnerability verdict. Raw log data is retained
only as restricted local evidence and is never included in the command result.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time
from typing import Callable
from uuid import uuid4

from .artifact import inspect_apk, sha256_file, verify_installed_apk
from .config import ScopeConfig
from .device import ADBDevice, DeviceLease
from .evidence import EvidenceContext, EvidenceStore, require_non_git_evidence_root
from .ui import load_workflow, replay


class ClientObservationError(ValueError):
    pass


_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_NAME = re.compile(r"[A-Za-z0-9_-]{1,80}\Z")
_LITERAL = re.compile(r"[A-Za-z0-9_:/=+\-]+\Z")
_MAX_CAPTURE_BYTES = 500_000


def _pattern_fragments(pattern: str) -> tuple[str, ...]:
    """Accept a small, linear-time regex subset: literals joined by ``.*``."""
    if not isinstance(pattern, str) or not 1 <= len(pattern) <= 120:
        raise ClientObservationError("Log pattern must be 1..120 characters")
    parts = tuple(pattern.split(".*"))
    if len(parts) > 5 or all(not part for part in parts) or any(
            part and not _LITERAL.fullmatch(part) for part in parts):
        raise ClientObservationError("Log pattern permits only literal tokens separated by up to four .* wildcards")
    return tuple(part.casefold() for part in parts if part)


def _line_matches(line: str, fragments: tuple[str, ...]) -> bool:
    folded = line.casefold()
    offset = 0
    for fragment in fragments:
        position = folded.find(fragment, offset)
        if position < 0:
            return False
        offset = position + len(fragment)
    return True


def _match_count(log_text: str, fragments: tuple[str, ...]) -> int:
    return sum(_line_matches(line, fragments) for line in log_text.splitlines())


class _AppPidLogCapture:
    def __init__(self, device: ADBDevice, pid: int):
        if pid <= 0:
            raise ClientObservationError("App process ID must be positive")
        self.device = device
        self.pid = pid
        self.process: subprocess.Popen | None = None
        self.reader: threading.Thread | None = None
        self._lock = threading.Lock()
        self._buffer = bytearray()
        self._overflow = False
        self._read_error = False

    def _drain(self) -> None:
        assert self.process is not None and self.process.stdout is not None
        try:
            while True:
                chunk = self.process.stdout.read1(4096)
                if not chunk:
                    break
                with self._lock:
                    available = _MAX_CAPTURE_BYTES - len(self._buffer)
                    self._buffer.extend(chunk[:available])
                    if len(chunk) > available:
                        self._overflow = True
        except Exception:
            with self._lock:
                self._read_error = True

    def start(self) -> None:
        args = [self.device.adb, "-s", self.device.serial, "logcat", "--pid", str(self.pid),
                "-v", "epoch", "-T", "1"]
        try:
            self.process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.reader = threading.Thread(target=self._drain, name="client-logcat-drain", daemon=True)
            self.reader.start()
            time.sleep(0.4)
            if self.process.poll() is not None:
                raise ClientObservationError("App-PID logcat exited before workflow replay")
            # logcat may print one older line on startup. Exclude it from the assertion.
            with self._lock:
                if self._read_error:
                    raise ClientObservationError("App-PID logcat could not be read")
                self._buffer.clear()
                self._overflow = False
        except Exception:
            self.stop()
            raise

    def stop(self) -> tuple[str, bool]:
        healthy = self.process is not None and self.process.poll() is None
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        if self.reader:
            self.reader.join(timeout=5)
        reader_done = self.reader is not None and not self.reader.is_alive()
        if self.process and self.process.stdout:
            self.process.stdout.close()
        with self._lock:
            data = bytes(self._buffer)
            overflow = self._overflow
            read_error = self._read_error
        return data.decode("utf-8", errors="replace"), bool(healthy and reader_done and not overflow and not read_error)


def _save_summary(evidence: EvidenceStore, run_id: str, summary: dict) -> None:
    folder = evidence.root / "client-runs"
    if folder.is_symlink():
        raise ClientObservationError("Client summary directory may not be a symlink")
    folder.mkdir(exist_ok=True)
    if folder.resolve(strict=True).parent != evidence.root:
        raise ClientObservationError("Client summary directory escapes the evidence root")
    path = folder / f"{run_id}.json"
    if path.is_symlink():
        raise ClientObservationError("Client summary path may not be a symlink")
    with path.open("x", encoding="utf-8") as output:
        json.dump(summary, output, ensure_ascii=False, sort_keys=True, indent=2)
        output.write("\n")
    if os.name != "nt":
        path.chmod(0o600)


def observe_client(config: ScopeConfig, *, workflow_name: str | None,
                   expected_artifact_sha256: str, log_pattern: str,
                   expect: str = "present", manual_seconds: int | None = None,
                   on_capture_started: Callable[[], None] | None = None) -> dict:
    """Observe a registered workflow or bounded operator window without APK install."""
    if not config.scope_id or not config.authorization or config.authorization.strip().upper() in {
            "TODO", "PLACEHOLDER", "REVIEW_REQUIRED"}:
        raise ClientObservationError("A recorded, non-placeholder assessment scope is required")
    config.validate_package(config.package_id)
    manual_mode = manual_seconds is not None
    if manual_mode:
        if workflow_name is not None or type(manual_seconds) is not int or not 5 <= manual_seconds <= 60:
            raise ClientObservationError("Manual mode needs no workflow and a 5..60 second window")
    elif not isinstance(workflow_name, str) or not _NAME.fullmatch(workflow_name):
        raise ClientObservationError("Workflow name must be a registered identifier")
    if not isinstance(expected_artifact_sha256, str) or not _SHA256.fullmatch(expected_artifact_sha256):
        raise ClientObservationError("Expected signed APK SHA-256 is required")
    if expect not in {"present", "absent"}:
        raise ClientObservationError("Expected log observation must be present or absent")
    fragments = _pattern_fragments(log_pattern)
    artifact = inspect_apk(config.artifact_path)
    if (not artifact.signature_verified or artifact.package_id != config.package_id or
            artifact.sha256 != expected_artifact_sha256):
        raise ClientObservationError("Selected signed APK differs from the approved scope or expected digest")
    workflow_digest = None if manual_mode else sha256_file(config.workflow_path)
    workflow = None if manual_mode else load_workflow(config.workflow_path, workflow_name)
    if workflow and workflow.package_id != config.package_id:
        raise ClientObservationError("Registered workflow package differs from the selected APK")
    if sha256_file(config.artifact_path) != expected_artifact_sha256:
        raise ClientObservationError("Selected APK changed before observation")
    require_non_git_evidence_root(config.evidence_root)

    evidence = EvidenceStore(config.evidence_root)
    started = datetime.now(timezone.utc).isoformat()
    run_id = uuid4().hex
    attempt_id = uuid4().hex
    with DeviceLease(config.device_serial, config.evidence_root.parent / ".leases"):
        device = ADBDevice(config.device_serial)
        device.ensure_online()
        installed_before = verify_installed_apk(device.adb, config.device_serial,
                                                config.package_id, artifact)
        if not installed_before.get("verified"):
            raise ClientObservationError("Installed APK identity could not be verified")
        if device.foreground_package() != config.package_id:
            raise ClientObservationError("Selected app must already be in the foreground")
        pid = device.package_pid(config.package_id)
        capture = _AppPidLogCapture(device, pid)
        log_text = ""
        capture_complete = False
        result = None
        manual_complete = False
        capture.start()
        try:
            if on_capture_started:
                on_capture_started()
            if manual_mode:
                time.sleep(manual_seconds)
                manual_complete = True
            else:
                result = replay(device, workflow, allowed_package=config.package_id)
                time.sleep(0.5)
        finally:
            log_text, capture_complete = capture.stop()
        try:
            stable_pid = device.package_pid(config.package_id) == pid
        except Exception:
            stable_pid = False
        installed_after = verify_installed_apk(device.adb, config.device_serial,
                                               config.package_id, artifact)
        identity_verified = bool(installed_after.get("verified") and stable_pid and
                                 sha256_file(config.artifact_path) == expected_artifact_sha256 and
                                 (manual_mode or sha256_file(config.workflow_path) == workflow_digest))

    workflow_complete = manual_complete if manual_mode else bool(result and result.completed)
    observation_mode = "MANUAL_WINDOW" if manual_mode else "REGISTERED_WORKFLOW"
    workflow_label = "operator_manual" if manual_mode else workflow_name
    context = EvidenceContext(
        run_id=run_id, attempt_id=attempt_id, test_id="CLIENT-LOG-OBS",
        condition=expect, artifact_sha256=artifact.sha256,
        package_id=config.package_id, device_serial=config.device_serial,
        workflow=workflow_label, checkpoint="after_observation_window",
        source_kind="TARGET_APP", collector="adb.logcat.app_pid",
        collector_version="1", collection_scope="app_pid_logcat",
        control_event=observation_mode, log_tag="ALL_APP_PID",
        capture_started=True, capture_complete=capture_complete,
        workflow_complete=workflow_complete, identity_verified=identity_verified,
        artifact_signer_sha256=artifact.signer_sha256,
        signed_apk_verified=True,
    )
    raw_record = evidence.capture_restricted_text(context, log_text)
    matches = _match_count(log_text, fragments)
    complete = bool(workflow_complete and capture_complete and identity_verified)
    summary = {
        "source_kind": "LIVE_CLIENT_OBSERVATION", "scope_id": config.scope_id,
        "observation_mode": observation_mode, "manual_seconds": manual_seconds,
        "run_id": run_id, "attempt_id": attempt_id,
        "started_at_utc": started, "completed_at_utc": datetime.now(timezone.utc).isoformat(),
        "package_id": config.package_id, "device_serial": config.device_serial,
        "artifact_sha256": artifact.sha256, "workflow": workflow_name,
        "workflow_sha256": workflow_digest,
        "workflow_completed": None if manual_mode else workflow_complete,
        "manual_window_completed": manual_complete if manual_mode else None,
        "workflow_steps_completed": sum(step.get("result") == "completed" for step in result.trace) if result else 0,
        "installed_identity_verified": identity_verified,
        "app_pid_stable": stable_pid, "capture_complete": capture_complete,
        "execution_state": "COMPLETED" if complete else "BLOCKED",
        "log_pattern_sha256": hashlib.sha256(log_pattern.encode()).hexdigest(),
        "log_match_count": matches, "expected_log_observation": expect,
        "assertion_met": (matches > 0 if expect == "present" else matches == 0) if complete else None,
        "restricted_evidence_id": raw_record.evidence_id,
        "security_verdict": None,
        "limitation": "App-PID log and UI observations do not establish a security finding or backend coverage",
    }
    _save_summary(evidence, run_id, summary)
    return summary
