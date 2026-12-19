"""Explicit-serial Android execution with bounded commands and device leases."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from uuid import uuid4


class DeviceError(RuntimeError):
    pass


def adb_path() -> str:
    sdk = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
    if sdk:
        name = "adb.exe" if os.name == "nt" else "adb"
        candidate = Path(sdk).expanduser() / "platform-tools" / name
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise DeviceError(f"Android SDK platform-tools adb is missing or not executable: {candidate}")
        return str(candidate.resolve())
    executable = shutil.which("adb")
    if not executable:
        raise DeviceError("adb is unavailable; set ANDROID_SDK_ROOT or ANDROID_HOME, or add platform-tools to PATH")
    return executable


def run_command(args: list[str], *, timeout: int = 30, max_output: int = 4_000_000) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DeviceError(f"Command failed or timed out: {Path(args[0]).name}: {exc}") from exc
    if len(result.stdout) + len(result.stderr) > max_output:
        raise DeviceError(f"{Path(args[0]).name} output exceeded {max_output} bytes")
    if result.returncode:
        detail = (result.stderr or result.stdout).decode("utf-8", errors="replace")[:1000]
        raise DeviceError(f"{Path(args[0]).name} exited {result.returncode}: {detail}")
    return result


def discover_devices() -> list[dict]:
    result = run_command([adb_path(), "devices", "-l"])
    devices = []
    for line in result.stdout.decode(errors="replace").splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 2:
            devices.append({"serial": fields[0], "state": fields[1], "details": fields[2:]})
    return devices


@dataclass(frozen=True)
class DeviceSnapshot:
    serial: str
    model: str
    api_level: str
    release: str
    fingerprint: str
    emulator: bool
    ro_debuggable: str
    observed_root: str = "UNKNOWN"

    def to_dict(self) -> dict:
        return asdict(self)


class DeviceLease:
    def __init__(self, serial: str, root: Path):
        if not re.fullmatch(r"[A-Za-z0-9_.:-]+", serial):
            raise DeviceError("Invalid device serial")
        self.root = Path(root).resolve()
        self.path = self.root / (serial.replace(":", "_") + ".lock")
        self.acquired = False

    def __enter__(self) -> "DeviceLease":
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise DeviceError(f"Device {self.path.stem} is leased; inspect {self.path} before manual recovery") from exc
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(f"pid={os.getpid()} acquired={time.time()}\n")
        self.acquired = True
        return self

    def __exit__(self, *_: object) -> None:
        if self.acquired:
            self.path.unlink(missing_ok=True)
            self.acquired = False


class ADBDevice:
    def __init__(self, serial: str):
        if not serial or not re.fullmatch(r"[A-Za-z0-9_.:-]+", serial):
            raise DeviceError("An explicit valid adb serial is required")
        self.serial = serial
        self.adb = adb_path()

    def command(self, *args: str, timeout: int = 30, max_output: int = 4_000_000) -> bytes:
        return run_command([self.adb, "-s", self.serial, *args], timeout=timeout, max_output=max_output).stdout

    def ensure_online(self) -> None:
        matching = [d for d in discover_devices() if d["serial"] == self.serial]
        if len(matching) != 1 or matching[0]["state"] != "device":
            raise DeviceError(f"Selected device {self.serial} is not online; observed: {matching}")

    def snapshot(self) -> DeviceSnapshot:
        self.ensure_online()
        def prop(name: str) -> str:
            return self.command("shell", "getprop", name).decode(errors="replace").strip()
        fingerprint = prop("ro.build.fingerprint")
        return DeviceSnapshot(
            serial=self.serial,
            model=prop("ro.product.model"),
            api_level=prop("ro.build.version.sdk"),
            release=prop("ro.build.version.release"),
            fingerprint=fingerprint,
            emulator=self.serial.startswith("emulator-") or "generic" in fingerprint.lower(),
            ro_debuggable=prop("ro.debuggable"),
        )

    def install(self, apk: Path) -> None:
        self.command("install", "-r", str(apk), timeout=120)

    def launch(self, package: str, activity: str, attempt_id: str | None = None) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_.]+", package) or not re.fullmatch(r"[A-Za-z0-9_.$]+", activity):
            raise DeviceError("Invalid package or activity component")
        args = ["shell", "am", "start", "-n", f"{package}/{activity}"]
        if attempt_id:
            if not re.fullmatch(r"[a-f0-9-]{36}", attempt_id):
                raise DeviceError("Invalid attempt ID")
            args += ["--es", "harness_attempt", attempt_id]
        self.command(*args, timeout=45)

    def stop(self, package: str) -> None:
        self.command("shell", "am", "force-stop", package)

    def hierarchy(self) -> str:
        remote = f"/sdcard/Download/harness-{uuid4().hex}.xml"
        try:
            self.command("shell", "uiautomator", "dump", remote, timeout=35)
            raw = self.command("exec-out", "cat", remote, timeout=20, max_output=2_000_000)
            return raw.decode("utf-8", errors="replace")
        finally:
            try:
                self.command("shell", "rm", "-f", remote, timeout=10)
            except DeviceError:
                pass

    def screenshot(self) -> bytes:
        result = self.command("exec-out", "screencap", "-p", timeout=30, max_output=12_000_000)
        if not result.startswith(b"\x89PNG\r\n\x1a\n"):
            raise DeviceError("screencap returned no valid PNG")
        return result

    def tap(self, x: int, y: int) -> None:
        if x < 0 or y < 0 or x > 10000 or y > 10000:
            raise DeviceError("Tap coordinates out of safety bounds")
        self.command("shell", "input", "tap", str(x), str(y), timeout=15)

    def package_pid(self, package: str) -> int:
        deadline = time.monotonic() + 6
        last_error = "not visible yet"
        while time.monotonic() < deadline:
            try:
                value = self.command("shell", "pidof", package, timeout=5).decode(errors="replace").strip().split()
                if len(value) == 1 and value[0].isdigit():
                    return int(value[0])
                last_error = f"pidof returned {value!r}"
            except DeviceError as exc:
                last_error = str(exc)
            time.sleep(0.2)
        raise DeviceError(f"Cannot establish one running process for {package} within 6s: {last_error}")

    def foreground_package(self) -> str:
        raw = self.command("shell", "dumpsys", "activity", "activities", timeout=15, max_output=300_000)
        output = raw.decode("utf-8", errors="replace")
        for label in ("topResumedActivity", "mResumedActivity"):
            matches = re.findall(rf"\b{label}\s*[:=]\s*ActivityRecord\{{[^\n}}]*?\s([A-Za-z0-9_.]+)/", output)
            packages = set(matches)
            if packages:
                if len(packages) != 1:
                    raise DeviceError(f"Ambiguous foreground package: {sorted(packages)}")
                return next(iter(packages))
        raise DeviceError("Could not establish the foreground package from Android activity state")

    def adb_version(self) -> str:
        raw = run_command([self.adb, "version"], timeout=10).stdout.decode("utf-8", errors="replace")
        match = re.search(r"^Version\s+([^\s]+)", raw, re.M)
        return match.group(1) if match else raw.splitlines()[0][:80]


class LogcatCapture:
    """Bounded application-tag capture. Never clears a shared system log buffer."""

    def __init__(self, device: ADBDevice, *, pid: int, tag: str = "HarnessLab"):
        if pid <= 0 or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,22}", tag):
            raise DeviceError("Invalid log capture PID or tag")
        self.device = device
        self.pid = pid
        self.tag = tag
        self.process: subprocess.Popen | None = None
        self.file = None
        self.path: Path | None = None

    def start(self) -> None:
        fd, name = tempfile.mkstemp(prefix="harness-logcat-", suffix=".txt")
        self.path = Path(name)
        self.file = os.fdopen(fd, "wb")
        args = [self.device.adb, "-s", self.device.serial, "logcat", "--pid", str(self.pid), "-v", "epoch", "-T", "1", "-s", f"{self.tag}:I", "*:S"]
        try:
            self.process = subprocess.Popen(args, stdout=self.file, stderr=subprocess.STDOUT)
            time.sleep(0.4)
            if self.process.poll() is not None:
                raise DeviceError("logcat exited before the workflow action")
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
        if self.file:
            self.file.close()
            self.file = None
        content = ""
        complete_size = True
        if self.path and self.path.is_file():
            complete_size = self.path.stat().st_size <= 2_000_000
            with self.path.open("rb") as stream:
                content = stream.read(2_000_000).decode("utf-8", errors="replace")
            self.path.unlink(missing_ok=True)
        return content, bool(healthy and complete_size)
