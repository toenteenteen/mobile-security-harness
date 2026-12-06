"""Bounded, lab-only Frida observation of one synthetic Android log call.

This adapter never assigns a security verdict or assessment coverage. It
attaches only to the source-controlled synthetic log lab on an emulator.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from uuid import UUID, uuid4

from .artifact import inspect_apk, verify_installed_apk
from .config import ScopeConfig
from .device import ADBDevice, DeviceError, DeviceLease
from .ui import load_workflow, replay


LAB_PACKAGE = "com.example.harnesslab"
FRIDA_VERSION = "17.9.11"
MAX_OUTPUT_BYTES = 65_536
WORKFLOW_EVENTS = {
    "secure_log_control": "SECURE_CONTROL",
    "insecure_log_case": "MARKER",
}
_SERIAL = re.compile(r"emulator-[0-9]+\Z")
_EVENTS = frozenset({"SECURE_CONTROL", "INSECURE_CONTROL", "MARKER"})


class FridaLabError(ValueError):
    """The synthetic observation could not safely run or complete."""


@dataclass(frozen=True)
class FridaObservation:
    validation_kind: str
    security_verdict: None
    source_kind: str
    status: str
    reason: str
    attempt_id: str
    device_serial: str
    package_id: str
    artifact_sha256: str
    frida_version: str
    script_sha256: str
    hook_ready: bool
    hook_events: tuple[str, ...]
    workflow_complete: bool
    installed_identity_before: bool
    installed_identity_after: bool
    process_stable: bool
    capture_complete: bool
    output_sha256: str
    output_truncated: bool
    cleanup_error: str | None

    def to_dict(self) -> dict:
        return asdict(self)


def _validate_scope(config: ScopeConfig, workflow_name: str) -> None:
    if (config.package_id != LAB_PACKAGE or config.build_variant != "LAB"
            or config.allowed_packages != (LAB_PACKAGE,)
            or not isinstance(config.authorization, str)
            or not config.authorization.strip()
            or config.authorization.strip().upper() in {"TODO", "PLACEHOLDER", "REVIEW_REQUIRED"}):
        raise FridaLabError("Frida observer is limited to the synthetic log lab package")
    if not _SERIAL.fullmatch(config.device_serial):
        raise FridaLabError("Frida observer requires an explicit lab emulator serial")
    if workflow_name not in WORKFLOW_EVENTS:
        raise FridaLabError("Only registered secure/insecure synthetic log workflows are supported")


def _script(attempt_id: str) -> str:
    """Install one pass-through hook; never emit the synthetic marker value."""
    try:
        if str(UUID(attempt_id)) != attempt_id:
            raise ValueError
    except ValueError as exc:
        raise FridaLabError("A canonical UUID attempt ID is required") from exc
    quoted = json.dumps(attempt_id)
    return (
        "(function () {\n"
        f"  const attempt = {quoted};\n"
        "  if (typeof Java === 'undefined') {\n"
        "    console.log('HARNESS_FRIDA_ERROR|' + attempt + '|JAVA_BRIDGE_UNAVAILABLE');\n"
        "    return;\n"
        "  }\n"
        "  Java.perform(function () {\n"
        "    const Log = Java.use('android.util.Log');\n"
        "    const method = Log.i.overload('java.lang.String', 'java.lang.String');\n"
        "    method.implementation = function (tag, message) {\n"
        "      const text = String(message);\n"
        "      if (String(tag) === 'HarnessLab' && text.indexOf('attempt_id=' + attempt + ' ') >= 0) {\n"
        "        let kind = null;\n"
        "        if (text.indexOf('SYNTHETIC_SECRET=LAB_ONLY_42') >= 0) kind = 'MARKER';\n"
        "        else if (text.indexOf('SECURE_ACTION_DONE') >= 0) kind = 'SECURE_CONTROL';\n"
        "        else if (text.indexOf('INSECURE_ACTION_DONE') >= 0) kind = 'INSECURE_CONTROL';\n"
        "        if (kind !== null) console.log('HARNESS_FRIDA_EVENT|' + attempt + '|' + kind);\n"
        "      }\n"
        "      return method.call(this, tag, message);\n"
        "    };\n"
        "    console.log('HARNESS_FRIDA_READY|' + attempt);\n"
        "  });\n"
        "})();\n"
    )


def _parse_output(raw: bytes, attempt_id: str) -> tuple[bool, tuple[str, ...], bool]:
    text = raw.decode("utf-8", errors="replace")
    ready = False
    error = False
    events: list[str] = []
    for line in text.splitlines():
        if f"HARNESS_FRIDA_READY|{attempt_id}" in line:
            ready = True
        if f"HARNESS_FRIDA_ERROR|{attempt_id}|" in line or "Error:" in line:
            error = True
        marker = f"HARNESS_FRIDA_EVENT|{attempt_id}|"
        if marker in line:
            event = line.split(marker, 1)[1].strip()
            if event in _EVENTS:
                events.append(event)
    return ready, tuple(events), error


def _failure_diagnostic(raw: bytes) -> str:
    """Return a fixed diagnostic code; never return raw CLI/app output."""
    text = raw.decode("utf-8", errors="replace").lower()
    if "unable to connect to remote frida-server: closed" in text:
        return "FRIDA_SERVER_CONNECTION_CLOSED"
    if "java_bridge_unavailable" in text:
        return "JAVA_BRIDGE_UNAVAILABLE"
    if "permission denied" in text:
        return "ATTACH_PERMISSION_DENIED"
    if "process not found" in text or "unable to find process" in text:
        return "APP_PROCESS_NOT_FOUND"
    if "failed to attach" in text:
        return "ATTACH_FAILED"
    return "CLI_ERROR_REDACTED" if text.strip() else "NO_CLI_OUTPUT"


class _FridaCapture:
    """Own the short-lived CLI process and its temporary script/output."""

    def __init__(self, serial: str, pid: int, attempt_id: str, *, seconds: int = 20,
                 executable: str | None = None):
        if not _SERIAL.fullmatch(serial) or type(pid) is not int or pid <= 0:
            raise FridaLabError("Frida capture needs a selected emulator and one positive app PID")
        if type(seconds) is not int or not 5 <= seconds <= 30:
            raise FridaLabError("Frida capture duration must be 5..30 seconds")
        self.serial = serial
        self.pid = pid
        self.attempt_id = attempt_id
        self.seconds = seconds
        self.executable = executable or shutil.which("frida")
        if not self.executable:
            raise FridaLabError("Frida CLI is unavailable")
        self.script = _script(attempt_id)
        self.script_sha256 = hashlib.sha256(self.script.encode("utf-8")).hexdigest()
        self.temp: tempfile.TemporaryDirectory | None = None
        self.output_file = None
        self.output_path: Path | None = None
        self.process: subprocess.Popen | None = None
        self.version = ""

    def start(self) -> None:
        version = subprocess.run([self.executable, "--version"], capture_output=True,
                                 text=True, timeout=5, check=False)
        self.version = version.stdout.strip()
        if version.returncode or self.version != FRIDA_VERSION:
            raise FridaLabError(f"Frida CLI {FRIDA_VERSION} is required for this lab observer")
        self.temp = tempfile.TemporaryDirectory(prefix="harness-frida-")
        folder = Path(self.temp.name)
        script_path = folder / "observe.js"
        script_path.write_text(self.script, encoding="utf-8")
        self.output_path = folder / "output.log"
        self.output_file = self.output_path.open("wb")
        command = [self.executable, "-D", self.serial, "-p", str(self.pid),
                   "-l", str(script_path), "-q", "-t", str(self.seconds),
                   "--exit-on-error", "--no-auto-reload"]
        try:
            self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                            stdout=self.output_file, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + min(8, self.seconds)
            while time.monotonic() < deadline:
                raw, truncated = self._read_output()
                ready, _, error = _parse_output(raw, self.attempt_id)
                if ready and not error and not truncated and self.process.poll() is None:
                    return
                if error or truncated or self.process.poll() is not None:
                    break
                time.sleep(0.1)
            raw, _ = self._read_output()
            raise FridaLabError("Frida hook did not become ready on the selected lab PID: "
                                + _failure_diagnostic(raw))
        except Exception:
            self.stop()
            raise

    def _read_output(self) -> tuple[bytes, bool]:
        if self.output_file:
            self.output_file.flush()
        if self.output_path is None or not self.output_path.exists():
            return b"", False
        with self.output_path.open("rb") as stream:
            raw = stream.read(MAX_OUTPUT_BYTES + 1)
        return raw[:MAX_OUTPUT_BYTES], len(raw) > MAX_OUTPUT_BYTES

    def stop(self) -> dict:
        was_alive = self.process is not None and self.process.poll() is None
        if was_alive:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        raw, truncated = self._read_output()
        if self.output_file:
            self.output_file.close()
            self.output_file = None
        ready, events, error = _parse_output(raw, self.attempt_id)
        result = {
            "ready": ready, "events": events, "error": error,
            "complete": bool(was_alive and ready and not error and not truncated),
            "output_sha256": hashlib.sha256(raw).hexdigest(),
            "output_truncated": truncated,
        }
        if self.temp:
            self.temp.cleanup()
            self.temp = None
        self.process = None
        return result


def observe_synthetic_log(config: ScopeConfig, workflow_name: str, *, seconds: int = 20) -> FridaObservation:
    """Observe one known lab action; caller gets no PASS/FAIL or MASVS result."""
    _validate_scope(config, workflow_name)
    artifact = inspect_apk(config.artifact_path)
    if artifact.package_id != LAB_PACKAGE or not artifact.signature_verified:
        raise FridaLabError("Selected signed APK is not the source-controlled synthetic log lab")
    device = ADBDevice(config.device_serial)
    snapshot = device.snapshot()
    if not snapshot.emulator:
        raise FridaLabError("Frida observer currently permits only a selected lab emulator")
    workflow = load_workflow(config.workflow_path, workflow_name)
    if workflow.package_id != LAB_PACKAGE:
        raise FridaLabError("Selected workflow is outside the synthetic log lab")
    attempt_id = str(uuid4())
    capture = None
    capture_result = {"ready": False, "events": (), "error": False, "complete": False,
                      "output_sha256": hashlib.sha256(b"").hexdigest(), "output_truncated": False}
    workflow_complete = False
    before_verified = False
    after_verified = False
    pid_stable = False
    reason = "Frida observation did not complete"
    cleanup_error = None
    with DeviceLease(config.device_serial, config.evidence_root.parent / ".leases"):
        before = verify_installed_apk(device.adb, device.serial, LAB_PACKAGE, artifact)
        before_verified = before["verified"] is True
        if not before_verified:
            raise FridaLabError("Installed lab APK does not byte-match the selected signed artifact")
        try:
            device.stop(LAB_PACKAGE)
            device.launch(LAB_PACKAGE, ".MainActivity", attempt_id)
            pid = device.package_pid(LAB_PACKAGE)
            capture = _FridaCapture(device.serial, pid, attempt_id, seconds=seconds)
            capture.start()
            workflow_result = replay(device, workflow, allowed_package=LAB_PACKAGE)
            workflow_complete = workflow_result.completed
            capture_result = capture.stop()
            capture = None
            try:
                pid_stable = device.package_pid(LAB_PACKAGE) == pid
            except DeviceError:
                pid_stable = False
            after_verified = verify_installed_apk(device.adb, device.serial, LAB_PACKAGE, artifact)["verified"] is True
            expected = WORKFLOW_EVENTS[workflow_name]
            healthy = (capture_result["complete"] and workflow_complete and
                       after_verified and pid_stable)
            if healthy and expected in capture_result["events"]:
                status, reason = "OBSERVED", "Registered lab log call was observed by the pass-through hook"
            else:
                status, reason = "INCONCLUSIVE", "Hook, workflow, process, artifact, or expected event was unverified"
        finally:
            if capture is not None:
                capture_result = capture.stop()
            try:
                device.stop(LAB_PACKAGE)
            except DeviceError as exc:
                cleanup_error = str(exc)
    if cleanup_error:
        status, reason = "INCONCLUSIVE", "Lab app cleanup did not complete"
    return FridaObservation(
        validation_kind="INSTRUMENTATION_OBSERVATION", security_verdict=None,
        source_kind="EMULATOR", status=status, reason=reason,
        attempt_id=attempt_id, device_serial=config.device_serial, package_id=LAB_PACKAGE,
        artifact_sha256=artifact.sha256, frida_version=FRIDA_VERSION,
        script_sha256=hashlib.sha256(_script(attempt_id).encode("utf-8")).hexdigest(),
        hook_ready=capture_result["ready"], hook_events=capture_result["events"],
        workflow_complete=workflow_complete, installed_identity_before=before_verified,
        installed_identity_after=after_verified, process_stable=pid_stable,
        capture_complete=capture_result["complete"],
        output_sha256=capture_result["output_sha256"],
        output_truncated=capture_result["output_truncated"], cleanup_error=cleanup_error,
    )
